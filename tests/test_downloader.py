import json
from pathlib import Path
from typing import Any

import httpx
import pytest

import downloader


def _handler_for_sources(requests: list[httpx.Request]) -> httpx.MockTransport:
    payloads: dict[str, Any] = {
        downloader.MITRE_REPO_URL: {
            "objects": [
                {
                    "type": "malware",
                    "name": "MalOne",
                    "x_mitre_aliases": ["MalOne", "AliasMal"],
                },
                {
                    "type": "intrusion-set",
                    "name": "ActorOne",
                    "aliases": ["ActorOne", "AliasActor"],
                },
            ]
        },
        downloader.MISP_THREAT_ACTOR_URL: {
            "values": [
                {"value": "ActorOne", "meta": {"synonyms": ["ActorTwo"]}},
                {"value": "ActorThree", "meta": {"synonyms": []}},
            ]
        },
        downloader.MISP_MALPEDIA_URL: {
            "values": [
                {"value": "MalOne", "meta": {"synonyms": ["SynMal"]}},
                {"value": "MalTwo", "meta": {"synonyms": ["MalTwo", "Other"]}},
            ]
        },
        downloader.MISP_MICROSOFT_ACTIVITY_GROUP_URL: {
            "values": [
                {
                    "value": "MicrosoftActor",
                    "meta": {"synonyms": ["MicrosoftAlias"]},
                },
                {"value": "ActorTwo", "meta": {"synonyms": ["MappedAlias"]}},
            ]
        },
        downloader.MICROSOFT_THREAT_ACTOR_MAPPING_URL: [
            {
                "Threat actor name": "MappedActor",
                "Origin/Threat": "Unknown",
                "Other names": "MappedAlias",
            },
            {
                "Threat actor name": "AnotherActor",
                "Origin/Threat": "Unknown",
                "Other names": "AnotherAlias",
            },
        ],
        downloader.MACOS_MALWARE_KB_URL: {
            "families": [{"name": "MacMal", "aliases": ["MacAlias"]}]
        },
    }
    for url in downloader.MISP_MALWARE_CLUSTER_URLS:
        payloads[url] = {
            "values": [
                {"value": "ClusterMal", "meta": {"synonyms": ["ClusterAlias"]}},
                {"value": "MalOne", "meta": {"synonyms": ["MalOne", "SynMal"]}},
            ]
        }

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=payloads[str(request.url)])

    return httpx.MockTransport(handler)


def test_fetch_json_returns_parsed_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert str(request.url) == "https://example.test/data.json"
        return httpx.Response(200, json={"ok": True})

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = downloader.fetch_json("https://example.test/data.json", client)

    assert result == {"ok": True}


def test_fetch_json_raises_for_http_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            downloader.fetch_json("https://example.test/fail", client)


def test_update_sources_writes_merged_and_deduplicated_files(
    tmp_path: Path,
) -> None:
    requests: list[httpx.Request] = []
    transport = _handler_for_sources(requests)

    with httpx.Client(transport=transport) as client:
        downloader.update_sources(output_dir=tmp_path, client=client)

    malwares = json.loads((tmp_path / "malwares.json").read_text(encoding="utf-8"))
    threat_actors = json.loads(
        (tmp_path / "threat_actors.json").read_text(encoding="utf-8")
    )

    assert malwares == {
        "MalOne": ["AliasMal", "SynMal"],
        "MalTwo": ["Other"],
        "ClusterMal": ["ClusterAlias"],
        "MacMal": ["MacAlias"],
    }
    assert threat_actors == {
        "ActorOne": [
            "ActorTwo",
            "AliasActor",
            "MappedAlias",
            "MappedActor",
        ],
        "ActorThree": [],
        "MicrosoftActor": ["MicrosoftAlias"],
        "AnotherActor": ["AnotherAlias"],
    }
    assert {str(request.url) for request in requests} == set(downloader.SOURCE_URLS)


def test_update_sources_does_not_write_files_on_http_error(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, request=request)

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(httpx.HTTPStatusError):
            downloader.update_sources(output_dir=tmp_path, client=client)

    assert not (tmp_path / "malwares.json").exists()
    assert not (tmp_path / "threat_actors.json").exists()


def test_update_sources_creates_output_directory(tmp_path: Path) -> None:
    requests: list[httpx.Request] = []
    output_dir = tmp_path / "nested" / "data"

    with httpx.Client(transport=_handler_for_sources(requests)) as client:
        downloader.update_sources(output_dir=output_dir, client=client)

    assert (output_dir / "malwares.json").is_file()
    assert (output_dir / "threat_actors.json").is_file()


def test_create_http_client_has_timeout() -> None:
    client = downloader.create_http_client()
    try:
        assert client.timeout.connect == downloader.DEFAULT_TIMEOUT
    finally:
        client.close()


def test_write_json_removes_temp_file_on_serialization_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "data.json"
    target.write_text('{"old": true}', encoding="utf-8")

    def fail(data: Any, file: Any) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(downloader.ujson, "dump", fail)

    with pytest.raises(RuntimeError, match="boom"):
        downloader._write_json(target, {"new": True})

    assert json.loads(target.read_text(encoding="utf-8")) == {"old": True}
    assert [path.name for path in tmp_path.iterdir()] == ["data.json"]


def test_update_sources_uses_default_client_and_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requests: list[httpx.Request] = []
    created_clients: list[httpx.Client] = []

    def create_client() -> httpx.Client:
        client = httpx.Client(transport=_handler_for_sources(requests))
        created_clients.append(client)
        return client

    monkeypatch.setattr(downloader, "create_http_client", create_client)
    monkeypatch.setattr(downloader, "DATA_DIR", tmp_path)

    downloader.update_sources()

    assert len(created_clients) == 1
    assert created_clients[0].is_closed
    assert (tmp_path / "malwares.json").is_file()
    assert (tmp_path / "threat_actors.json").is_file()
