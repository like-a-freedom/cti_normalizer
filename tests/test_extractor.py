import json
from pathlib import Path
from typing import Any

import pytest

import extractor

MOCKS_DIR = Path(__file__).resolve().parent / "fixtures"


def load_json(path: Path) -> Any:
    with path.open(encoding="utf-8") as file:
        return json.load(file)


class TestExtractor:
    def test_extract_mitre_data(self) -> None:
        data = load_json(MOCKS_DIR / "raw/mitre/mitre_data.json")
        result = extractor.extract_mitre_data(data)
        assert isinstance(result, tuple)
        assert result[0]["ADVSTORESHELL"] == [
            "ADVSTORESHELL",
            "AZZY",
            "EVILTOSS",
            "NETUI",
            "Sedreco",
        ]
        assert result[1]["menuPass"] == [
            "menuPass",
            "Cicada",
            "POTASSIUM",
            "Stone Panda",
            "APT10",
            "Red Apollo",
            "CVNX",
            "HOGFISH",
        ]

    def test_extract_misp_clusters(self) -> None:
        data = load_json(MOCKS_DIR / "raw/misp/misp_malpedia.json")
        result = extractor.extract_misp_cluster(data)
        assert isinstance(result, dict)
        assert result["Pkybot"] == ["Bublik", "Pykbot", "TBag"]
        assert result["PLEAD (Windows)"] == ["DRAWDOWN", "GOODTIMES", "Linopid"]

    def test_extract_thales_data(self) -> None:
        data = load_json(MOCKS_DIR / "raw/thales/thales_cti.json")
        result = extractor.extract_thales_data(data)
        assert isinstance(result, list)
        assert result[0] == ["Cobalt Lyceum", "HEXANE"]
        assert result[1] == [
            "APT 34",
            "APT34",
            "CHRYSENE",
            "Clayslide",
            "Crambus",
            "Greenbug",
            "Helix Kitten",
            "Helminth",
            "IRN2",
            "OilRig",
            "Twisted Kitten",
        ]

    def test_merge_sources(self) -> None:
        dict1 = {
            "key_01": ["value_01", "value_02", "value_03"],
            "key_02": ["value_10", "value_11"],
            "key_03": ["value_01"],
        }
        dict2 = {
            "key_01": ["value_01"],
            "key_02": ["value_02", "value_10", "value_20"],
            "key_04": ["value_04"],
        }
        result = extractor.merge_sources(dict1, dict2)
        assert result == {
            "key_01": ["value_01", "value_02", "value_03"],
            "key_02": ["value_02", "value_10", "value_11", "value_20"],
            "key_03": ["value_01"],
            "key_04": ["value_04"],
        }

    def test_deduplicate_key_values(self) -> None:
        duplicated = {
            "key_01": ["key_01", "value_02", "value_03", "key_01"],
            "key_02": ["value_10", "value_11"],
            "key_03": ["key_03"],
        }
        result = extractor.deduplicate_key_values(duplicated)
        assert result == {
            "key_01": ["value_02", "value_03"],
            "key_02": ["value_10", "value_11"],
            "key_03": [],
        }


def test_deduplicate_key_values_removes_key_values_without_mutating_input() -> None:
    duplicated = {
        "key_01": ["key_01", "key_01", "value_02"],
        "key_02": ["key_02", "key_02"],
    }

    result = extractor.deduplicate_key_values(duplicated)

    assert result == {"key_01": ["value_02"], "key_02": []}
    assert duplicated == {
        "key_01": ["key_01", "key_01", "value_02"],
        "key_02": ["key_02", "key_02"],
    }


def test_merge_sources_does_not_mutate_or_alias_inputs() -> None:
    dict1 = {"shared": ["b"], "only_first": ["x"]}
    dict2 = {"shared": ["a"], "only_second": ["y"]}

    result = extractor.merge_sources(dict1, dict2)
    result["only_first"].append("mutated")
    result["shared"].append("mutated")

    assert dict1 == {"shared": ["b"], "only_first": ["x"]}
    assert dict2 == {"shared": ["a"], "only_second": ["y"]}


def test_extract_misp_cluster_rejects_non_dict() -> None:
    with pytest.raises(TypeError):
        extractor.extract_misp_cluster([])


def test_extract_misp_cluster_rejects_non_list_values() -> None:
    with pytest.raises(TypeError):
        extractor.extract_misp_cluster({"values": "not-a-list"})


def test_extract_thales_data_rejects_non_list() -> None:
    with pytest.raises(TypeError):
        extractor.extract_thales_data({})


def test_extract_mitre_data_requires_objects_key() -> None:
    with pytest.raises(KeyError):
        extractor.extract_mitre_data({})


def test_extract_mitre_data_rejects_non_dict() -> None:
    with pytest.raises(TypeError):
        extractor.extract_mitre_data([])


def test_extract_mitre_data_rejects_non_list_objects() -> None:
    with pytest.raises(TypeError):
        extractor.extract_mitre_data({"objects": "not-a-list"})


def test_extract_mitre_data_normalizes_and_handles_missing_aliases() -> None:
    data = {
        "objects": [
            {
                "type": "malware",
                "name": " Mal ",
                "x_mitre_aliases": [" Mal ", " Alias ", "Alias", ""],
            },
            {"type": "malware", "name": "NoAliases"},
            {"type": "malware", "name": "NullAliases", "x_mitre_aliases": None},
            {"type": "intrusion-set", "name": " Actor ", "aliases": None},
            {"type": "other", "name": "Ignore"},
            {"type": "malware"},
            {"type": "malware", "name": "  "},
            "not-an-object",
        ]
    }

    malware, actors = extractor.extract_mitre_data(data)

    assert malware == {
        "Mal": ["Mal", "Alias"],
        "NoAliases": [],
        "NullAliases": [],
    }
    assert actors == {"Actor": []}


def test_extract_misp_cluster_normalizes_and_handles_missing_fields() -> None:
    data = {
        "values": [
            {
                "value": " Mal ",
                "meta": {"synonyms": [" Syn ", "Syn", "", 1]},
            },
            {"value": "NoMeta"},
            {"value": "NullMeta", "meta": None},
            {"value": "BadSynonyms", "meta": {"synonyms": None}},
            {"value": ""},
            {"value": None},
            {"value": " NotList ", "meta": {"synonyms": "Syn"}},
            "not-an-object",
        ]
    }

    assert extractor.extract_misp_cluster(data) == {
        "Mal": ["Syn"],
        "NoMeta": [],
        "NullMeta": [],
        "BadSynonyms": [],
        "NotList": [],
    }


def test_extract_thales_data_normalizes_and_handles_missing_aliases() -> None:
    data = [
        {"alias": [" A ", "A", ""]},
        {},
        {"alias": None},
        "not-an-object",
    ]
    assert extractor.extract_thales_data(data) == [["A"], [], [], []]


def test_extract_microsoft_mapping() -> None:
    data = [
        {
            "Threat actor name": " Actor One ",
            "Origin/Threat": "Russia",
            "Other names": " Alias One, Alias Two ,Alias One, ",
        },
        {"Threat actor name": "Actor Two", "Other names": ""},
        {"Threat actor name": "Actor Three"},
        {"Threat actor name": "Actor Four", "Other names": None},
        {"Threat actor name": "  ", "Other names": "Ignored"},
        {"Threat actor name": None, "Other names": "Ignored"},
        {"Other names": "Ignored"},
        "not-an-object",
    ]

    assert extractor.extract_microsoft_mapping(data) == {
        "Actor One": ["Alias One", "Alias Two"],
        "Actor Two": [],
        "Actor Three": [],
        "Actor Four": [],
    }


def test_extract_microsoft_mapping_rejects_non_list() -> None:
    with pytest.raises(TypeError):
        extractor.extract_microsoft_mapping({})


def test_extract_macos_malware_kb() -> None:
    data = {
        "families": [
            {
                "name": " Family One ",
                "aliases": [" Alias One ", "Alias One", "", 1],
            },
            {"name": "Family Two"},
            {"name": "Family Three", "aliases": None},
            {"name": ""},
            {"name": None},
            "not-an-object",
        ]
    }

    assert extractor.extract_macos_malware_kb(data) == {
        "Family One": ["Alias One"],
        "Family Two": [],
        "Family Three": [],
    }


def test_extract_macos_malware_kb_rejects_invalid_shapes() -> None:
    with pytest.raises(TypeError):
        extractor.extract_macos_malware_kb([])
    with pytest.raises(TypeError):
        extractor.extract_macos_malware_kb({"families": "not-a-list"})


def test_merge_sources_with_priority_preserves_primary_canonicals() -> None:
    primary = {
        "Canon": ["OldAlias"],
        "Other": [],
        "Second": ["SecondAlias"],
    }
    extra_one = {
        "Canon": ["NewAlias"],
        "OldAlias": ["DerivedAlias"],
        "BrandNew": ["SharedAlias", "Other"],
        "Conflict": ["Second"],
        "": ["Ignored"],
    }
    extra_two = {
        "BrandNew": ["SecondAlias", "AnotherAlias"],
        "BrandNewTwo": ["SecondAlias"],
        "Canon": ["OldAlias"],
        "KeepAlias": ["OldAlias", "Other"],
        "Fresh": ["FreshAlias"],
    }

    result = extractor.merge_sources_with_priority(primary, extra_one, extra_two)

    assert result == {
        "Canon": ["OldAlias", "NewAlias", "DerivedAlias", "KeepAlias"],
        "Other": ["BrandNew", "SharedAlias", "AnotherAlias"],
        "Second": ["SecondAlias", "Conflict", "BrandNewTwo"],
        "Fresh": ["FreshAlias"],
    }
    assert primary == {
        "Canon": ["OldAlias"],
        "Other": [],
        "Second": ["SecondAlias"],
    }


def test_merge_sources_with_priority_handles_duplicate_aliases_and_self() -> None:
    primary = {"Canon": ["Alias"]}
    extra = {
        "Canon": ["Canon", "Alias", "Alias"],
        "New": ["New", "Alias"],
    }

    result = extractor.merge_sources_with_priority(primary, extra)

    assert result == {"Canon": ["Alias", "New"]}
