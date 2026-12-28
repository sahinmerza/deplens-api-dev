from psycopg import Connection

def start_pipeline_run(conn: Connection,source: str) -> int:

    query = """
        INSERT INTO pipeline_runs (
            source,
            status
        )
        VALUES (%s, 'running')
        RETURNING id;
    """
    result = conn.execute(query,(source,)).fetchone()
    return result["id"]

def complete_pipeline_run(conn: Connection,run_id: int,records_upserted: int) -> None:

    query = """
        UPDATE pipeline_runs
        SET status = 'completed',
            records_upserted = %s,
            finished_at = NOW(),
            error_message = NULL
        WHERE id = %s;
    """
    conn.execute(query,(records_upserted, run_id))

def fail_pipeline_run(conn: Connection,run_id: int,error_message: str) -> None:

    query = """
        UPDATE pipeline_runs
        SET status = 'failed',
            records_upserted = 0,
            error_message = %s,
            finished_at = NOW()
        WHERE id = %s;
    """
    conn.execute(query,(error_message, run_id))