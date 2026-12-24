import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import httpx
import ujson

import extractor
from paths import DATA_DIR

DEFAULT_TIMEOUT: float = 60.0
MAX_WORKERS: int = 8

_MISP_CLUSTER_BASE_URL: str = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/"
)

MITRE_REPO_URL: str = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
MISP_THREAT_ACTOR_URL: str = f"{_MISP_CLUSTER_BASE_URL}threat-actor.json"
MISP_MALPEDIA_URL: str = f"{_MISP_CLUSTER_BASE_URL}malpedia.json"
MISP_BANKERS_URL: str = f"{_MISP_CLUSTER_BASE_URL}banker.json"
MISP_RANSOMWARE_URL: str = f"{_MISP_CLUSTER_BASE_URL}ransomware.json"
MISP_RAT_URL: str = f"{_MISP_CLUSTER_BASE_URL}rat.json"
MISP_BACKDOOR_URL: str = f"{_MISP_CLUSTER_BASE_URL}backdoor.json"
MISP_BOTNET_URL: str = f"{_MISP_CLUSTER_BASE_URL}botnet.json"
MISP_STEALER_URL: str = f"{_MISP_CLUSTER_BASE_URL}stealer.json"
MISP_WIPER_URL: str = f"{_MISP_CLUSTER_BASE_URL}wiper.json"
MISP_CRYPTOMINERS_URL: str = f"{_MISP_CLUSTER_BASE_URL}cryptominers.json"
MISP_STALKERWARE_URL: str = f"{_MISP_CLUSTER_BASE_URL}stalkerware.json"
MISP_EXPLOIT_KIT_URL: str = f"{_MISP_CLUSTER_BASE_URL}exploit-kit.json"
MISP_TDS_URL: str = f"{_MISP_CLUSTER_BASE_URL}tds.json"
MISP_ANDROID_URL: str = f"{_MISP_CLUSTER_BASE_URL}android.json"
MISP_IOS_URL: str = f"{_MISP_CLUSTER_BASE_URL}ios.json"
MISP_MICROSOFT_ACTIVITY_GROUP_URL: str = (
    f"{_MISP_CLUSTER_BASE_URL}microsoft-activity-group.json"
)
MICROSOFT_THREAT_ACTOR_MAPPING_URL: str = (
    "https://raw.githubusercontent.com/microsoft/mstic/master/"
    "PublicFeeds/ThreatActorNaming/MicrosoftMapping.json"
)
MACOS_MALWARE_KB_URL: str = (
    "https://raw.githubusercontent.com/stuartjash/macos-malware-kb/main/data/kb.json"
)

MISP_MALWARE_CLUSTER_URLS: tuple[str, ...] = (
    MISP_BANKERS_URL,
    MISP_RANSOMWARE_URL,
    MISP_RAT_URL,
    MISP_BACKDOOR_URL,
    MISP_BOTNET_URL,
    MISP_STEALER_URL,
    MISP_WIPER_URL,
    MISP_CRYPTOMINERS_URL,
    MISP_STALKERWARE_URL,
    MISP_EXPLOIT_KIT_URL,
    MISP_TDS_URL,
    MISP_ANDROID_URL,
    MISP_IOS_URL,
)

SOURCE_URLS: tuple[str, ...] = (
    MITRE_REPO_URL,
    MISP_THREAT_ACTOR_URL,
    MISP_MALPEDIA_URL,
    MISP_MICROSOFT_ACTIVITY_GROUP_URL,
    MICROSOFT_THREAT_ACTOR_MAPPING_URL,
    MACOS_MALWARE_KB_URL,
    *MISP_MALWARE_CLUSTER_URLS,
)


def create_http_client() -> httpx.Client:
    return httpx.Client(timeout=DEFAULT_TIMEOUT)


def fetch_json(url: str, client: httpx.Client) -> Any:
    response = client.get(url)
    response.raise_for_status()
    return response.json()


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    try:
        with tmp_path.open("x", encoding="utf-8") as file:
            ujson.dump(data, file)
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _fetch_sources(client: httpx.Client) -> dict[str, Any]:
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = {
            url: executor.submit(fetch_json, url, client) for url in SOURCE_URLS
        }
        return {url: future.result() for url, future in futures.items()}


def update_sources(
    output_dir: Path | None = None,
    client: httpx.Client | None = None,
) -> None:
    target_dir = DATA_DIR if output_dir is None else output_dir
    owns_client = client is None
    http_client = create_http_client() if client is None else client

    try:
        payloads = _fetch_sources(http_client)
    finally:
        if owns_client:
            http_client.close()

    mitre_malware_names, mitre_threat_actor_names = extractor.extract_mitre_data(
        payloads[MITRE_REPO_URL]
    )
    misp_threat_actor_names = extractor.extract_misp_cluster(
        payloads[MISP_THREAT_ACTOR_URL]
    )
    malpedia_malwares = extractor.extract_misp_cluster(payloads[MISP_MALPEDIA_URL])

    malware_sources = [
        extractor.merge_sources(mitre_malware_names, malpedia_malwares),
        *(
            extractor.extract_misp_cluster(payloads[url])
            for url in MISP_MALWARE_CLUSTER_URLS
        ),
        extractor.extract_macos_malware_kb(payloads[MACOS_MALWARE_KB_URL]),
    ]
    malwares = extractor.deduplicate_key_values(
        extractor.merge_sources_with_priority(*malware_sources)
    )

    actor_sources = [
        extractor.merge_sources(mitre_threat_actor_names, misp_threat_actor_names),
        extractor.extract_misp_cluster(payloads[MISP_MICROSOFT_ACTIVITY_GROUP_URL]),
        extractor.extract_microsoft_mapping(
            payloads[MICROSOFT_THREAT_ACTOR_MAPPING_URL]
        ),
    ]
    threat_actors = extractor.deduplicate_key_values(
        extractor.merge_sources_with_priority(*actor_sources)
    )

    _write_json(target_dir / "malwares.json", malwares)
    _write_json(target_dir / "threat_actors.json", threat_actors)
