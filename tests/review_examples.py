"""Write a new synthetic review directory for local development, without overwrites."""

import argparse
import json
from pathlib import Path

from test_review import CLOUD, PROFILE, VENDOR, snapshot


def create(folder):
    folder.mkdir(mode=0o700)
    data = snapshot([VENDOR])
    profiles = {"profiles": [PROFILE | {"enabled": False}, CLOUD | {"enabled": False}]}
    for name, value in (("advisories", data), ("models", profiles)):
        with (folder / (name + ".json")).open("x") as stream:
            json.dump(value, stream, indent=2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    create(parser.parse_args().directory)
