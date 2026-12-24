from models import MalwareNormalizedModel, ThreatActorNormalizedModel


def test_models_defaults_are_none() -> None:
    malware = MalwareNormalizedModel()
    assert malware.canonical_name is None
    assert malware.synonyms is None
    assert malware.info is None

    actor = ThreatActorNormalizedModel()
    assert actor.canonical_name is None
    assert actor.synonyms is None
    assert actor.info is None


def test_models_serialize_to_dict() -> None:
    malware = MalwareNormalizedModel(
        canonical_name="TrickBot",
        synonyms=["Totbrick"],
        info="Fuzzy match by synonym",
    )
    assert malware.model_dump() == {
        "canonical_name": "TrickBot",
        "synonyms": ["Totbrick"],
        "info": "Fuzzy match by synonym",
    }

    actor = ThreatActorNormalizedModel(canonical_name="UNC2452")
    assert actor.model_dump() == {
        "canonical_name": "UNC2452",
        "synonyms": None,
        "info": None,
    }
