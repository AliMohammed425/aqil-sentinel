"""One-shot Compose migration and least-privilege runtime provisioning."""

import os
import re

import psycopg
from alembic import command
from alembic.config import Config
from psycopg import sql
from sqlalchemy.engine import make_url


def provision(url, password):
    if not re.fullmatch("[0-9a-f]{64}", password):
        raise ValueError("APP_DB_PASSWORD must be 32 random bytes in lowercase hex")
    owner = make_url(url)
    with psycopg.connect(
        owner.set(drivername="postgresql").render_as_string(hide_password=False)
    ) as conn:
        role = "aqil_web_local"
        if not conn.execute(
            "SELECT 1 FROM pg_roles WHERE rolname=%s", (role,)
        ).fetchone():
            verifier = conn.pgconn.encrypt_password(
                password.encode(), role.encode(), b"scram-sha-256"
            )
            conn.execute(
                sql.SQL("CREATE ROLE aqil_web_local LOGIN PASSWORD {}").format(
                    sql.Literal(verifier.decode())
                )
            )
        else:
            # Never reset or adopt an existing privileged role.
            if not conn.execute(
                """SELECT 1 FROM pg_roles WHERE rolname=%s AND rolcanlogin
                AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls OR rolreplication)
                AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=pg_roles.oid)""",
                (role,),
            ).fetchone():
                raise RuntimeError("Unsafe web role")
            with psycopg.connect(
                owner.set(
                    drivername="postgresql", username=role, password=password
                ).render_as_string(hide_password=False)
            ):
                pass
        conn.execute("GRANT USAGE ON SCHEMA public TO aqil_web_local")
        conn.execute("GRANT SELECT,INSERT ON adapter_checks, scanner_trials, review_exercises, factory_events, skill_reviews TO aqil_web_local")
        conn.execute("GRANT SELECT ON alembic_version,app_metadata TO aqil_web_local")
        conn.execute("GRANT SELECT,INSERT,UPDATE ON local_accounts TO aqil_web_local")
        conn.execute(
            "GRANT SELECT,INSERT,DELETE ON identity_sessions TO aqil_web_local"
        )
        conn.execute(
            "GRANT SELECT,INSERT,UPDATE,DELETE ON identity_limits TO aqil_web_local"
        )
        conn.execute("GRANT SELECT,INSERT ON identity_audit TO aqil_web_local")
        conn.execute(
            "GRANT SELECT,INSERT,DELETE,UPDATE (enabled) ON mcp_servers TO aqil_web_local"
        )
        conn.execute("GRANT SELECT,INSERT,DELETE ON mcp_grants TO aqil_web_local")
        conn.execute("GRANT EXECUTE ON FUNCTION mcp_read(text) TO aqil_web_local")
        conn.execute("GRANT EXECUTE ON FUNCTION inventory_read(text,uuid,text,integer) TO aqil_web_local")
        conn.execute("GRANT USAGE ON SEQUENCE identity_audit_id_seq TO aqil_web_local")


if __name__ == "__main__":
    command.upgrade(Config("alembic.ini"), "head")
    provision(os.environ["DATABASE_URL"], os.environ["APP_DB_PASSWORD"])
