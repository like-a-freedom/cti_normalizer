import jellyfish
import pytest
from rapidfuzz.distance import JaroWinkler


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("TrickBot", "TrickBotx"),
        ("Totbrick", "Totbrik"),
        ("NOBELIUM", "NOBELIU"),
        ("Wizard Spider", "Wizard Spide"),
        ("", "anything"),
    ],
)
def test_rapidfuzz_jaro_winkler_matches_jellyfish(left: str, right: str) -> None:
    assert JaroWinkler.similarity(left, right) == pytest.approx(
        jellyfish.jaro_winkler_similarity(left, right),
        abs=1e-12,
    )
