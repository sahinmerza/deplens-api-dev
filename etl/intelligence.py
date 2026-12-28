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