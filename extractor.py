from typing import Any

type SourceMap = dict[str, list[str]]


def _extract_names(raw_names: Any) -> list[str]:
    if not isinstance(raw_names, list):
        return []
    names: list[str] = []
    seen: set[str] = set()
    for raw_name in raw_names:
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip()
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def extract_mitre_data(data: dict[str, Any]) -> tuple[SourceMap, SourceMap]:
    if not isinstance(data, dict):
        raise TypeError("Only `dict` type is allowed as an argument")

    malware_names: SourceMap = {}
    threat_actor_names: SourceMap = {}
    objects = data["objects"]
    if not isinstance(objects, list):
        raise TypeError("`objects` must be a list")
    for item in objects:
        if not isinstance(item, dict):
            continue
        raw_name = item.get("name")
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip()
        if not name:
            continue
        item_type = item.get("type")
        if item_type == "malware":
            malware_names[name] = _extract_names(item.get("x_mitre_aliases"))
        elif item_type == "intrusion-set":
            threat_actor_names[name] = _extract_names(item.get("aliases"))
    return malware_names, threat_actor_names


def extract_misp_cluster(data: dict[str, Any]) -> SourceMap:
    if not isinstance(data, dict):
        raise TypeError("Only `dict` type is allowed as an argument")

    result: SourceMap = {}
    values = data["values"]
    if not isinstance(values, list):
        raise TypeError("`values` must be a list")
    for item in values:
        if not isinstance(item, dict):
            continue
        raw_value = item.get("value")
        if not isinstance(raw_value, str):
            continue
        value = raw_value.strip()
        if not value:
            continue
        meta = item.get("meta")
        synonyms = meta.get("synonyms") if isinstance(meta, dict) else None
        result[value] = _extract_names(synonyms)
    return result


def extract_thales_data(data: list[dict[str, Any]]) -> list[list[str]]:
    """
    Extracts threat actors from Thales CTI.
    Note that it ignores internal `ATKXX` IDs.
    """
    if not isinstance(data, list):
        raise TypeError("Only `list` type is allowed as an argument")

    return [
        _extract_names(item.get("alias")) if isinstance(item, dict) else []
        for item in data
    ]


def extract_microsoft_mapping(data: list[dict[str, Any]]) -> SourceMap:
    if not isinstance(data, list):
        raise TypeError("Only `list` type is allowed as an argument")

    result: SourceMap = {}
    for item in data:
        if not isinstance(item, dict):
            continue
        raw_name = item.get("Threat actor name")
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip()
        if not name:
            continue
        raw_other_names = item.get("Other names")
        other_names = (
            _extract_names(raw_other_names.split(","))
            if isinstance(raw_other_names, str)
            else []
        )
        result[name] = other_names
    return result


def extract_macos_malware_kb(data: dict[str, Any]) -> SourceMap:
    if not isinstance(data, dict):
        raise TypeError("Only `dict` type is allowed as an argument")

    result: SourceMap = {}
    families = data["families"]
    if not isinstance(families, list):
        raise TypeError("`families` must be a list")
    for item in families:
        if not isinstance(item, dict):
            continue
        raw_name = item.get("name")
        if not isinstance(raw_name, str):
            continue
        name = raw_name.strip()
        if not name:
            continue
        result[name] = _extract_names(item.get("aliases"))
    return result


def merge_sources(dict1: SourceMap, dict2: SourceMap) -> SourceMap:
    """Merge dicts on the same keys, deduplicating and sorting shared values."""
    result: SourceMap = {key: list(values) for key, values in dict1.items()}

    for key, values in dict2.items():
        if key in result:
            result[key] = sorted(set(result[key]) | set(values))
        else:
            result[key] = list(values)

    return result


def merge_sources_with_priority(
    primary: SourceMap,
    *additional_sources: SourceMap,
) -> SourceMap:
    """Add sources without demoting canonical names already in the primary data.

    New entries attach to an existing canonical when their own name or any alias
    resolves to it. Aliases that would collide with another canonical or alias
    are skipped so the primary mapping stays deterministic.
    """
    result: SourceMap = {key: list(values) for key, values in primary.items()}
    alias_owner: dict[str, str] = {}
    for canonical, synonyms in result.items():
        for synonym in synonyms:
            alias_owner.setdefault(synonym, canonical)

    for source in additional_sources:
        for raw_canonical, raw_synonyms in source.items():
            canonical = raw_canonical.strip()
            if not canonical:
                continue
            synonyms = _extract_names(raw_synonyms)

            target: str | None = None
            if canonical in result:
                target = canonical
            elif canonical in alias_owner:
                target = alias_owner[canonical]
            else:
                for synonym in synonyms:
                    if synonym in result:
                        target = synonym
                        break
                    owner = alias_owner.get(synonym)
                    if owner is not None:
                        target = owner
                        break

            if target is None:
                target = canonical
                result[target] = []

            for candidate in (canonical, *synonyms):
                if not candidate or candidate == target:
                    continue
                if candidate in result:
                    continue
                owner = alias_owner.get(candidate)
                if owner is not None and owner != target:
                    continue
                if candidate not in result[target]:
                    result[target].append(candidate)
                    alias_owner.setdefault(candidate, target)

    return result


def deduplicate_key_values(data: SourceMap) -> SourceMap:
    """Return a copy without values equal to their key's name."""
    return {
        key: [item for item in values if item != key]
        for key, values in data.items()
    }
