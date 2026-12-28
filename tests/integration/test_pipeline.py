import pytest

from etl import runner

from app.repositories.packages import upsert_package

PACKAGE = {
    "ecosystem": "PyPI",
    "name": "test-package",
    "latest_version": "1.0.0",
    "summary": "Pipeline integration test"
}

def test_successful_pipeline(db, monkeypatch):

    monkeypatch.setattr(runner, "get_connection", db)

    def load(conn, records):
        for record in records:
            upsert_package(conn, record)
        return len(records)

    result = runner.run_pipeline(
        source="TEST",
        extract=lambda: [PACKAGE],
        load=load
    )

    with db() as conn:
        run = conn.execute(
            """
            SELECT *
            FROM pipeline_runs
            WHERE id = %s;
            """,
            (result["run_id"],)
        ).fetchone()

        assert run["status"] == "completed"
        assert run["records_upserted"] == 1
        assert run["finished_at"] is not None

@pytest.mark.parametrize("failure_stage",["extract", "load"])

def test_failed_pipeline(db,monkeypatch,failure_stage):
    monkeypatch.setattr(runner, "get_connection", db)

    def extract():
        if failure_stage == "extract":
            raise RuntimeError("Simulated failure")
        return [PACKAGE]

    def load(conn, records):
        upsert_package(conn, records[0])
        raise RuntimeError("Simulated failure")

    with pytest.raises(RuntimeError,match="Simulated failure"):
        runner.run_pipeline(source="TEST",extract=extract,load=load)

    with db() as conn:
        run = conn.execute(
            "SELECT * FROM pipeline_runs;"
        ).fetchone()

        count = conn.execute(
            "SELECT COUNT(*) AS total FROM packages;"
        ).fetchone()["total"]

        assert run["status"] == "failed"
        assert run["records_upserted"] == 0
        assert run["error_message"] == "Simulated failure"

        assert count == 0