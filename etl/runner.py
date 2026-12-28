import logging
from collections.abc import Callable

from psycopg import Connection

from app.db import get_connection

from app.repositories.pipeline_runs import (
    start_pipeline_run,
    complete_pipeline_run,
    fail_pipeline_run
)

logger = logging.getLogger(__name__)

def run_pipeline(
    source: str,
    extract: Callable[[], list[dict]],
    load: Callable[[Connection, list[dict]], int]
) -> dict:

    # Transaction 1: Record execution start
    with get_connection() as conn:
        run_id = start_pipeline_run(conn, source)

    try:

        # Extract and transform outside the transaction
        records = extract()

        # Transaction 2: Load and record success
        with get_connection() as conn:

            count = load(conn, records)

            complete_pipeline_run(conn,run_id,count)

    except Exception as exc:

        # Separate transaction to preserve failure information
        try:
            with get_connection() as conn:
                fail_pipeline_run(conn,run_id,str(exc))
        except Exception:
            logger.exception("Could not record pipeline failure: %s",run_id)
        raise

    return {
        "run_id": run_id,
        "source": source,
        "status": "completed",
        "records_upserted": count
    }