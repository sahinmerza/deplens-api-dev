import logging

from app.db import get_connection
from app.repositories.scans import get_tracked_cve_ids

from app.clients.kev import get_kev_catalog
from app.clients.epss import get_epss_scores

from app.repositories.kev import sync_kev_catalog
from app.repositories.epss import upsert_epss_scores

from etl.runner import run_pipeline

def refresh_kev() -> dict:
    return run_pipeline(
        source="KEV",
        extract=get_kev_catalog,
        load=sync_kev_catalog
    )

def refresh_epss(cve_ids: list[str]) -> dict:
    return run_pipeline(
        source="EPSS",
        extract=lambda: get_epss_scores(cve_ids),
        load=upsert_epss_scores
    )

logger = logging.getLogger(__name__)

def refresh_tracked_epss() -> dict | None:
    with get_connection() as conn:
        cve_ids = get_tracked_cve_ids(conn)

    if not cve_ids:
        logger.info("No tracked CVEs. Skipping EPSS refresh.")
        return None

    logger.info("Refreshing EPSS scores for %s CVEs",len(cve_ids))
    return refresh_epss(cve_ids)