import os

import psycopg
import pytest

from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row

from app.config import DATABASE_URL

TEST_DATABASE = "deplens_integration_test"

@pytest.fixture
def db():
    if os.getenv("RUN_DB_TESTS") != "1":
        pytest.skip("Database integration tests are disabled")

    test_dsn = make_conninfo(DATABASE_URL,dbname=TEST_DATABASE)

    def connect():
        return psycopg.connect(test_dsn,row_factory=dict_row,connect_timeout=5)

    with connect() as conn:
        database = conn.execute(
            "SELECT current_database() AS name;"
        ).fetchone()["name"]

        if database != TEST_DATABASE:
            raise RuntimeError("Integration tests require an isolated database")

        conn.execute(
            """
            TRUNCATE TABLE
                scan_findings,
                scan_dependencies,
                scans,
                projects,
                vulnerability_aliases,
                vulnerabilities,
                packages,
                epss_scores,
                kev_catalog,
                pipeline_runs
            RESTART IDENTITY;
            """
        )

    return connect