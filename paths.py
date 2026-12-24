from pathlib import Path

DATA_DIR: Path = Path(__file__).resolve().parent / "data"
MALWARES_PATH: Path = DATA_DIR / "malwares.json"
THREAT_ACTORS_PATH: Path = DATA_DIR / "threat_actors.json"
