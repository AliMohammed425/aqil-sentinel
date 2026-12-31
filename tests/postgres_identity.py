"""Run identity tests in an ephemeral, loopback-only PostgreSQL instance."""

import os
import secrets
import subprocess
import sys
import time


def docker(*args, **kwargs):
    return subprocess.check_output(["docker", *args], text=True, **kwargs).strip()


def main():
    password = secrets.token_hex(32)
    cid = docker(
        "run",
        "--rm",
        "-d",
        "-e",
        "POSTGRES_PASSWORD",
        "-e",
        "POSTGRES_DB=aqil_test_identity",
        "-p",
        "127.0.0.1::5432",
        "--tmpfs",
        "/var/lib/postgresql/data",
        "postgres:17",
        env={**os.environ, "POSTGRES_PASSWORD": password},
    )
    try:
        port = docker("port", cid, "5432/tcp").split(":")[-1]
        url = f"postgresql+psycopg://postgres:{password}@127.0.0.1:{port}/aqil_test_identity"
        for _ in range(60):
            try:
                docker("exec", cid, "pg_isready", "-h", "127.0.0.1", "-U", "postgres")
                break
            except subprocess.CalledProcessError:
                time.sleep(0.5)
        else:
            raise RuntimeError("Test PostgreSQL unavailable")
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/test_identity.py",
                "tests/test_gateway.py",
                "tests/test_adapters.py",
                "tests/test_cloud.py",
                "tests/test_private.py",
                "tests/test_scanners.py",
                "tests/test_exercises.py",
                "tests/test_factory.py",
                "tests/test_review.py",
                "-q",
                "--tb=short",
            ],
            env={**os.environ, "AQIL_TEST_DATABASE": url},
            check=True,
        )
    finally:
        docker("stop", cid)


if __name__ == "__main__":
    main()
