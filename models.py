from pydantic import BaseModel


class _NormalizedModel(BaseModel):
    canonical_name: str | None = None
    synonyms: list[str] | None = None
    info: str | None = None


class ThreatActorNormalizedModel(_NormalizedModel):
    pass


class MalwareNormalizedModel(_NormalizedModel):
    pass
