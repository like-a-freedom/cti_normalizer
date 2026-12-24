import tomllib
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_declares_installable_modules_and_data() -> None:
    config = tomllib.loads(
        (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )

    assert config["build-system"]["build-backend"] == "setuptools.build_meta"
    setuptools_config = config["tool"]["setuptools"]
    assert set(setuptools_config["py-modules"]) == {
        "downloader",
        "extractor",
        "models",
        "normalizer",
        "paths",
    }
    assert setuptools_config["packages"] == ["data"]
    assert setuptools_config["package-data"]["data"] == ["*.json"]
    assert (PROJECT_ROOT / "data" / "__init__.py").is_file()
