"""WSL host command for the initial local-only account set."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from datetime import UTC, datetime

from backend.enroll import HASH, USERS


def main():
    path = Path.home() / ".aqil-phase10-enrollment.txt"
    tokens = {name: secrets.token_urlsafe(24) for name in USERS}
    deadline = int(time.time()) + 86400
    hashes = {name: HASH.hash(token) for name, token in tokens.items()}
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as out:
        print("Expires", datetime.fromtimestamp(deadline, UTC).isoformat(), file=out)
        for name, token in tokens.items():
            print(name, token, file=out)
        out.flush()
        os.fsync(out.fileno())
    subprocess.run(["docker", "compose", "run", "--rm", "--no-deps", "-T",
                    "app", "python", "-m", "backend.enroll", "bootstrap"],
                   input=json.dumps(dict(hashes=hashes, deadline=deadline)), text=True, check=True)
    print("Enrollment file:", path, "expires", datetime.fromtimestamp(deadline, UTC))


if __name__ == "__main__":
    main()
