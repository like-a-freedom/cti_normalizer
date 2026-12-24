import json
from collections.abc import Mapping
from functools import lru_cache
from pathlib import Path

from rapidfuzz import process
from rapidfuzz.distance import JaroWinkler

from models import MalwareNormalizedModel, ThreatActorNormalizedModel
from paths import DATA_DIR, MALWARES_PATH, THREAT_ACTORS_PATH

type SourceMap = dict[str, list[str]]

DATA_PATH = DATA_DIR

THREAT_ACTOR_SIMILARITY_RATIO: float = 0.7
MALWARE_SIMILARITY_RATIO: float = 0.8
MIN_FUZZY_LENGTH: int = 5

STRICT_CANONICAL_INFO = "Strict match by canonical name"
FUZZY_CANONICAL_INFO = "Fuzzy match by canonical name"
FUZZY_SYNONYM_INFO = "Fuzzy match by synonym"
NO_MATCH_INFO = "No match found"

_CACHE_MAX_SIZE = 4096


def _clean_source_map(data: Mapping[str, list[str]]) -> SourceMap:
    cleaned: SourceMap = {}
    for raw_canonical, raw_synonyms in data.items():
        canonical = raw_canonical.strip()
        if not canonical:
            continue
        synonyms = cleaned.setdefault(canonical, [])
        seen = set(synonyms)
        for raw_synonym in raw_synonyms:
            synonym = raw_synonym.strip()
            if not synonym or synonym == canonical or synonym in seen:
                continue
            seen.add(synonym)
            synonyms.append(synonym)
    return cleaned


class NameIndex:
    """In-memory exact and fuzzy lookup index for canonical names and synonyms."""

    def __init__(
        self,
        data: Mapping[str, list[str]],
        threshold: float,
        min_fuzzy_length: int = MIN_FUZZY_LENGTH,
    ) -> None:
        self.data: SourceMap = _clean_source_map(data)
        self.threshold: float = threshold
        self.min_fuzzy_length: int = min_fuzzy_length

        self._exact_canonical: dict[str, str] = {}
        self._casefold_canonical: dict[str, str] = {}
        self._exact_synonyms: dict[str, str] = {}
        self._casefold_synonyms: dict[str, str] = {}
        self._labels: list[str] = []
        self._owners: list[str] = []
        self._label_is_canonical: list[bool] = []
        self._cache: dict[str, tuple[str, str]] = {}

        for canonical, synonyms in self.data.items():
            key = canonical
            self._exact_canonical[key] = canonical
            self._casefold_canonical.setdefault(key.casefold(), canonical)
            self._labels.append(key.casefold())
            self._owners.append(canonical)
            self._label_is_canonical.append(True)

        for canonical, synonyms in self.data.items():
            for synonym in synonyms:
                key = synonym
                self._exact_synonyms.setdefault(key, canonical)
                self._casefold_synonyms.setdefault(key.casefold(), canonical)
                self._labels.append(key.casefold())
                self._owners.append(canonical)
                self._label_is_canonical.append(False)

    def synonyms(self, canonical: str) -> list[str]:
        return list(self.data.get(canonical, []))

    def match(self, query: str) -> tuple[str, str]:
        cached = self._cache.get(query)
        if cached is not None:
            return cached

        result = self._match(query)

        if len(self._cache) >= _CACHE_MAX_SIZE:
            self._cache.clear()
        self._cache[query] = result
        return result

    def _match(self, query: str) -> tuple[str, str]:
        key = query.strip()
        casefold_key = key.casefold()

        canonical = self._exact_canonical.get(key)
        if canonical is not None:
            return canonical, STRICT_CANONICAL_INFO

        canonical = self._casefold_canonical.get(casefold_key)
        if canonical is not None:
            return canonical, STRICT_CANONICAL_INFO

        canonical = self._exact_synonyms.get(key)
        if canonical is not None:
            return canonical, FUZZY_SYNONYM_INFO

        canonical = self._casefold_synonyms.get(casefold_key)
        if canonical is not None:
            return canonical, FUZZY_SYNONYM_INFO

        if len(casefold_key) >= self.min_fuzzy_length:
            hit = process.extractOne(
                casefold_key,
                self._labels,
                scorer=JaroWinkler.similarity,
                score_cutoff=self.threshold,
            )
            if hit is not None:
                _, _, index = hit
                label_index = int(index)
                info = (
                    FUZZY_CANONICAL_INFO
                    if self._label_is_canonical[label_index]
                    else FUZZY_SYNONYM_INFO
                )
                return self._owners[label_index], info

        return query, NO_MATCH_INFO


def _load_json_file(path: Path) -> SourceMap:
    with path.open(encoding="utf-8") as file:
        data: SourceMap = json.load(file)
    return _clean_source_map(data)


def load_malware_db() -> SourceMap:
    return _load_json_file(MALWARES_PATH)


def load_threat_actor_db() -> SourceMap:
    return _load_json_file(THREAT_ACTORS_PATH)


@lru_cache(maxsize=1)
def _malware_data() -> SourceMap:
    return load_malware_db()


@lru_cache(maxsize=1)
def _threat_actor_data() -> SourceMap:
    return load_threat_actor_db()


@lru_cache(maxsize=1)
def _malware_index() -> NameIndex:
    return NameIndex(_malware_data(), MALWARE_SIMILARITY_RATIO)


@lru_cache(maxsize=1)
def _threat_actor_index() -> NameIndex:
    return NameIndex(_threat_actor_data(), THREAT_ACTOR_SIMILARITY_RATIO)


def _is_canonical_malware_name(malware_name: str) -> bool:
    return malware_name in _malware_data()


def _is_canonical_threat_actor_name(threat_actor_name: str) -> bool:
    return threat_actor_name in _threat_actor_data()


def _get_malware_synonyms(malware_name: str) -> list[str]:
    return list(_malware_data().get(malware_name, []))


def _get_threat_actor_synonyms(threat_actor_name: str) -> list[str]:
    return list(_threat_actor_data().get(threat_actor_name, []))


def _normalize_name[T: (ThreatActorNormalizedModel, MalwareNormalizedModel)](
    query: str,
    index: NameIndex,
    model_type: type[T],
    return_synonyms: bool,
) -> T:
    canonical, info = index.match(query)
    synonyms = (
        index.synonyms(canonical)
        if return_synonyms and info != NO_MATCH_INFO
        else None
    )
    return model_type(
        canonical_name=canonical,
        synonyms=synonyms,
        info=info,
    )


def normalize_threat_actor_name(
    threat_actor_name: str, return_synonyms: bool = False
) -> ThreatActorNormalizedModel:
    return _normalize_name(
        threat_actor_name,
        _threat_actor_index(),
        ThreatActorNormalizedModel,
        return_synonyms,
    )


def normalize_malware_name(
    malware_name: str, return_synonyms: bool = False
) -> MalwareNormalizedModel:
    return _normalize_name(
        malware_name,
        _malware_index(),
        MalwareNormalizedModel,
        return_synonyms,
    )
