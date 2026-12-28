import hashlib
import logging

from app.db import get_connection

from app.clients.osv import (normalize_vulnerability,extract_aliases)

from app.services.scanner import scan_dependencies

from app.repositories.packages import upsert_package
from app.repositories.vulnerabilities import save_vulnerability
from app.repositories.epss import upsert_epss_scores
from app.repositories.kev import sync_kev_catalog

from app.repositories.scans import (
    create_scan,
    complete_scan,
    fail_scan,
    insert_scan_dependencies,
    insert_scan_findings
)

logger = logging.getLogger(__name__)

def run_scan(
    project_id: int,
    manifest_filename: str,
    manifest_content: bytes,
    dependencies: list[dict]
) -> dict:

    manifest_hash = hashlib.sha256(manifest_content).hexdigest()

    # Transaction 1: Create scan record
    with get_connection() as conn:
        scan_id = create_scan(conn,project_id,manifest_filename,manifest_hash)

    try:
        # Extract and transform
        result = scan_dependencies(dependencies,include_intelligence=True)
        intelligence = result["intelligence"]

        # Transaction 2: Persist all scan data
        with get_connection() as conn:

            for package in intelligence["packages"]:
                upsert_package(conn, package)

            for record in intelligence["vulnerabilities"]:

                vulnerability = normalize_vulnerability(record)
                aliases = extract_aliases(record)

                save_vulnerability(conn,vulnerability,aliases)

            upsert_epss_scores(conn,intelligence["epss_scores"])

            if intelligence["kev_catalog"] is not None:
                sync_kev_catalog(conn,intelligence["kev_catalog"])

            dependency_count = insert_scan_dependencies(conn,scan_id,result["dependencies"])
            finding_count = insert_scan_findings(conn,scan_id,result["findings"])

            complete_scan(conn, scan_id)

    except Exception as exc:
        try:
            with get_connection() as conn:
                fail_scan(conn, scan_id, str(exc))

        except Exception:
            logger.exception("Could not record scan failure: %s",scan_id)

        raise

    return {
        "scan_id": scan_id,
        "project_id": project_id,
        "manifest_hash": manifest_hash,
        "status": "completed",
        "dependency_count": dependency_count,
        "finding_count": finding_count
    }