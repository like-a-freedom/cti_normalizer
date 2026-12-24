import json
import os
import pathlib
import subprocess
import sys

import pytest

import normalizer as norm
from normalizer import NameIndex

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestNormalizer:
    def test_is_canonical_malware_name(self) -> None:
        assert norm._is_canonical_malware_name("3PARA RAT") is True
        assert norm._is_canonical_malware_name("CobaltStrike") is False
        assert norm._is_canonical_malware_name("AZZY") is False
        assert norm._is_canonical_malware_name(" ") is False

    def test_is_canonical_threat_actor_name(self) -> None:
        assert norm._is_canonical_threat_actor_name("Fox Kitten") is True
        assert norm._is_canonical_threat_actor_name("Parisite") is False
        assert norm._is_canonical_threat_actor_name(" ") is False

    def test_get_malware_synonyms(self) -> None:
        assert norm._get_malware_synonyms("TerraStealer") == [
            "SONE",
            "StealerOne",
            "Taurus Loader Stealer Module",
        ]
        assert norm._get_malware_synonyms(" ") == []

    def test_get_threat_actor_synonyms(self) -> None:
        assert norm._get_threat_actor_synonyms("APT1") == [
            "Brown Fox",
            "Byzantine Candor",
            "COMMENT PANDA",
            "Comment Crew",
            "Comment Group",
            "Comment Panda",
            "G0006",
            "GIF89a",
            "Group 3",
            "PLA Unit 61398",
            "ShadyRAT",
            "TG-8223",
        ]
        assert norm._get_threat_actor_synonyms(" ") == []

    def test_normalize_threat_actor_name_synonyms_return_synonyms(self) -> None:
        result = norm.normalize_threat_actor_name("NOBELIUM", return_synonyms=True)
        assert result.model_dump() == {
            "canonical_name": "APT29",
            "synonyms": [
                "ATK7",
                "Blue Kitsune",
                "BlueBravo",
                "COZY BEAR",
                "Cloaked Ursa",
                "Cozy Bear",
                "CozyDuke",
                "Dark Halo",
                "G0016",
                "Grizzly Steppe",
                "Group 100",
                "ICE RELIC",
                "ICECAP",
                "IRON HEMLOCK",
                "IRON RITUAL",
                "ITG11",
                "Midnight Blizzard",
                "Minidionis",
                "NOBELIUM",
                "Nobelium",
                "NobleBaron",
                "SeaDuke",
                "SolarStorm",
                "TA421",
                "The Dukes",
                "UAC-0029",
                "UNC2452",
                "UNC3524",
                "YTTRIUM",
            ],
            "info": "Fuzzy match by synonym",
        }

    def test_normalize_threat_actor_name_synonym_return_no_synonyms(self) -> None:
        result = norm.normalize_threat_actor_name("NOBELIUM", return_synonyms=False)
        assert result.canonical_name == "APT29"
        assert result.synonyms is None

    def test_normalize_threat_actor_name_no_match(self) -> None:
        result = norm.normalize_threat_actor_name(
            "23rjnewrjgbliwbv2", return_synonyms=False
        )
        assert result.canonical_name == "23rjnewrjgbliwbv2"
        assert result.info == "No match found"

    def test_normalize_threat_actor_name_strict_cname_no_synonyms(self) -> None:
        result = norm.normalize_threat_actor_name(
            "Transparent Tribe", return_synonyms=False
        )
        assert result.canonical_name == "Transparent Tribe"

    def test_normalize_malware_name_synonyms_return_synonyms(self) -> None:
        result = norm.normalize_malware_name("Totbrick", return_synonyms=True)
        assert result.model_dump() == {
            "canonical_name": "TrickBot",
            "synonyms": [
                "TSPY_TRICKLOAD",
                "TheTrick",
                "Totbrick",
                "TrickLoader",
                "Trickster",
                "Trickbot",
                "Trickloader",
            ],
            "info": "Fuzzy match by synonym",
        }

    def test_normalize_malware_name_synonyms_return_no_synonyms(self) -> None:
        result = norm.normalize_malware_name("Totbrick", return_synonyms=False)
        assert result.canonical_name == "TrickBot"

    def test_normalize_malware_names_from_additional_dictionaries(self) -> None:
        ransomware = norm.normalize_malware_name("Roza")
        assert ransomware.canonical_name == "RozaLocker Ransomware"
        assert ransomware.info == "Fuzzy match by synonym"

        assert (
            norm.normalize_malware_name("WellMess").info
            == "Strict match by canonical name"
        )

        adload = norm.normalize_malware_name("OSX/Adload", return_synonyms=True)
        assert adload.canonical_name == "Lador"
        assert adload.info == "Fuzzy match by synonym"
        assert "OSX/Adload" in (adload.synonyms or [])

    def test_normalize_threat_actor_names_from_additional_dictionaries(self) -> None:
        mapped = norm.normalize_threat_actor_name("Storm-0852")
        assert mapped.canonical_name == "Berry Sandstorm"
        assert mapped.info == "Fuzzy match by synonym"

        # New sources must not turn an established alias into a canonical name.
        assert norm.normalize_threat_actor_name("BARIUM").canonical_name == "APT41"
        assert (
            norm.normalize_threat_actor_name("Canary Typhoon").canonical_name
            == "BlackTech"
        )

    def test_bundled_dictionaries_are_clean(self) -> None:
        for data in (norm.load_malware_db(), norm.load_threat_actor_db()):
            for canonical, synonyms in data.items():
                assert canonical == canonical.strip()
                assert canonical
                assert canonical not in synonyms
                assert all(synonym == synonym.strip() and synonym for synonym in synonyms)
                assert len(synonyms) == len(set(synonyms))

    def test_normalize_malware_name_strict_cname_no_synonyms(self) -> None:
        result = norm.normalize_malware_name("TRITON", return_synonyms=False)
        assert result.canonical_name == "TRITON"
        assert result.info == "Strict match by canonical name"

    def test_normalize_malware_name_no_match(self) -> None:
        result = norm.normalize_malware_name(
            "23rjnewrjgbliwbv2", return_synonyms=False
        )
        assert result.canonical_name == "23rjnewrjgbliwbv2"
        assert result.info == "No match found"

    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("trickbot", "TrickBot"),
            ("  TrickBot  ", "TrickBot"),
            ("TRITON", "TRITON"),
        ],
    )
    def test_case_insensitive_and_trimmed_exact_canonical(
        self, query: str, expected: str
    ) -> None:
        result = norm.normalize_malware_name(query)
        assert result.canonical_name == expected
        assert result.info == "Strict match by canonical name"

    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("nobelium", "APT29"),
            ("  nobelium  ", "APT29"),
            ("wizard spider", "Wizard Spider"),
        ],
    )
    def test_case_insensitive_and_trimmed_exact_names(
        self, query: str, expected: str
    ) -> None:
        result = norm.normalize_threat_actor_name(query)
        assert result.canonical_name == expected

    def test_fuzzy_canonical_match_malware(self) -> None:
        result = norm.normalize_malware_name("TrickBotx")
        assert result.model_dump() == {
            "canonical_name": "TrickBot",
            "synonyms": None,
            "info": "Fuzzy match by canonical name",
        }

    def test_fuzzy_canonical_match_threat_actor(self) -> None:
        result = norm.normalize_threat_actor_name("Wizard Spide")
        assert result.model_dump() == {
            "canonical_name": "Wizard Spider",
            "synonyms": None,
            "info": "Fuzzy match by canonical name",
        }

    def test_fuzzy_synonym_match_malware(self) -> None:
        result = norm.normalize_malware_name("Totbrik")
        assert result.canonical_name == "TrickBot"
        assert result.info == "Fuzzy match by synonym"

    def test_fuzzy_synonym_match_threat_actor(self) -> None:
        result = norm.normalize_threat_actor_name("NOBELIU")
        assert result.canonical_name == "APT29"
        assert result.info == "Fuzzy match by synonym"

    def test_fuzzy_match_is_case_insensitive(self) -> None:
        result = norm.normalize_threat_actor_name("nobelius")
        assert result.canonical_name == "APT29"
        assert result.info == "Fuzzy match by synonym"

    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("DneSpy", "DneSpy"),
            ("Immortal Stealer", "Immortal Stealer"),
        ],
    )
    def test_normalize_malware_trims_canonical_names(
        self, query: str, expected: str
    ) -> None:
        result = norm.normalize_malware_name(query)
        assert result.canonical_name == expected
        assert result.info == "Strict match by canonical name"

    def test_normalize_threat_actor_trims_canonical_names(self) -> None:
        result = norm.normalize_threat_actor_name("Stealth Mango and Tangelo")
        assert result.canonical_name == "Stealth Mango and Tangelo"
        assert result.info == "Strict match by canonical name"

    def test_normalize_removes_self_referencing_synonyms(self) -> None:
        result = norm.normalize_malware_name("PS1", return_synonyms=True)
        assert result.canonical_name == "PS1"
        assert result.synonyms == []

    def test_short_names_do_not_fuzzy_match(self) -> None:
        malware = norm.normalize_malware_name("Orzx")
        assert malware.canonical_name == "Orzx"
        assert malware.info == "No match found"

        actor = norm.normalize_threat_actor_name("RTMx")
        assert actor.canonical_name == "RTMx"
        assert actor.info == "No match found"

    def test_ambiguous_synonym_is_deterministic(self) -> None:
        first = norm.normalize_threat_actor_name("NOBELIUM")
        second = norm.normalize_threat_actor_name("NOBELIUM")
        assert first.canonical_name == second.canonical_name == "APT29"

    def test_import_works_from_another_working_directory(self) -> None:
        code = (
            "import normalizer as norm; "
            "print(norm.normalize_malware_name('TrickBot').canonical_name)"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=PROJECT_ROOT.parent,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert completed.stdout.strip() == "TrickBot"

    def test_import_does_not_import_httpx(self) -> None:
        code = (
            "import sys, normalizer; "
            "print('httpx' in sys.modules, 'downloader' in sys.modules)"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(PROJECT_ROOT)
        completed = subprocess.run(
            [sys.executable, "-c", code],
            cwd=PROJECT_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert completed.stdout.strip() == "False False"


class TestNameIndex:
    def test_exact_canonical_takes_precedence_over_synonym(self) -> None:
        index = NameIndex(
            {
                "Canon": ["Syn"],
                "Other": ["Canon"],
            },
            threshold=0.8,
        )
        canonical, info = index.match("Canon")
        assert canonical == "Canon"
        assert info == "Strict match by canonical name"

    def test_exact_synonym_match_is_case_insensitive(self) -> None:
        index = NameIndex({"Canon": ["Syn"]}, threshold=0.8)
        assert index.match("syn") == ("Canon", "Fuzzy match by synonym")

    def test_fuzzy_disabled_for_short_queries(self) -> None:
        index = NameIndex({"Canon": []}, threshold=0.1, min_fuzzy_length=5)
        assert index.match("Can") == (
            "Can",
            "No match found",
        )
        assert index.match("Canorr")[0] == "Canon"

    def test_fuzzy_matching_is_case_insensitive(self) -> None:
        index = NameIndex({"Triton": ["Alias"]}, threshold=0.8)
        assert index.match("tritonx") == (
            "Triton",
            "Fuzzy match by canonical name",
        )
        assert index.match("aliasx") == (
            "Triton",
            "Fuzzy match by synonym",
        )

    def test_whitespace_and_duplicates_are_normalized(self) -> None:
        index = NameIndex(
            {
                " Canon ": [" Syn ", "Syn", "Canon", ""],
                "Canon": ["Other"],
                "  ": ["Ghost"],
            },
            threshold=0.8,
        )
        assert index.match("canon") == ("Canon", "Strict match by canonical name")
        assert index.synonyms("Canon") == ["Syn", "Other"]
        assert index.match("  syn  ") == ("Canon", "Fuzzy match by synonym")
        assert index.match(" ") == (" ", "No match found")
        assert index.synonyms("") == []

    def test_fuzzy_synonym_and_canonical_info_strings(self) -> None:
        index = NameIndex({"Malware": ["Alia"]}, threshold=0.8)
        assert index.match("Malware1") == (
            "Malware",
            "Fuzzy match by canonical name",
        )
        assert index.match("Aliax") == ("Malware", "Fuzzy match by synonym")

    def test_synonyms_accessor_returns_copy(self) -> None:
        index = NameIndex({"Canon": ["Syn"]}, threshold=0.8)
        synonyms = index.synonyms("Canon")
        synonyms.append("Mutated")
        assert index.synonyms("Canon") == ["Syn"]
        assert index.synonyms("Unknown") == []

    def test_match_result_is_cached(self) -> None:
        index = NameIndex({"Canon": ["Syn"]}, threshold=0.8)
        first = index.match("Canonn")
        second = index.match("Canonn")
        assert first == second

    def test_empty_string_is_no_match(self) -> None:
        index = NameIndex({"Canon": ["Syn"]}, threshold=0.8)
        canonical, info = index.match("   ")
        assert canonical == "   "
        assert info == "No match found"

    def test_cache_evicts_when_full(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(norm, "_CACHE_MAX_SIZE", 1)
        index = NameIndex({"Canon": ["Syn"]}, threshold=0.8)
        assert index.match("Canon") == ("Canon", "Strict match by canonical name")
        assert index.match("Unknown") == ("Unknown", "No match found")
        assert list(index._cache) == ["Unknown"]

    def test_load_malware_db_returns_mapping(self) -> None:
        data = norm.load_malware_db()
        assert isinstance(data, dict)
        assert any(key == "TrickBot" for key in data)

    def test_load_threat_actor_db_returns_mapping(self) -> None:
        data = norm.load_threat_actor_db()
        assert isinstance(data, dict)
        assert any(key == "UNC2452" for key in data)

    def test_load_json_file_helper_reads_file(self, tmp_path: pathlib.Path) -> None:
        path = tmp_path / "data.json"
        path.write_text(json.dumps({"A": ["B"]}), encoding="utf-8")
        assert norm._load_json_file(path) == {"A": ["B"]}
