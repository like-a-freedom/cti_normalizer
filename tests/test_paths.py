from pathlib import Path

import paths


def test_paths_are_absolute_and_point_to_repository_data() -> None:
    assert paths.DATA_DIR.is_absolute()
    assert paths.DATA_DIR == Path(paths.__file__).resolve().parent / "data"
    assert paths.MALWARES_PATH == paths.DATA_DIR / "malwares.json"
    assert paths.THREAT_ACTORS_PATH == paths.DATA_DIR / "threat_actors.json"


def test_data_files_exist() -> None:
    assert paths.MALWARES_PATH.is_file()
    assert paths.THREAT_ACTORS_PATH.is_file()
