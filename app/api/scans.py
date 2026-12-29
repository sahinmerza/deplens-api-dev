from decimal import Decimal
from typing import Annotated, Literal

import logging

import httpx
import psycopg

from fastapi import APIRouter, HTTPException, UploadFile, Query

from app.db import get_connection
from app.parser import parse_manifest

from app.api.uploads import read_manifest_upload
from app.api.schemas import ScanResponse
from app.api.schemas import (FindingsPage,ScanDependencyResponse)

from app.repositories.projects import get_project
from app.repositories.reports import (list_scan_findings,list_scan_dependencies)
from app.services.scan_service import run_scan

from app.api.dependencies import DatabaseConnection
from app.api.schemas import ScanDetailResponse

from app.repositories.scans import (list_project_scans,get_scan)

from app.api.schemas import ScanSummaryResponse
from app.repositories.analytics import get_scan_summary

logger = logging.getLogger(__name__)

router = APIRouter(tags=["Scans"])

MAX_DEPENDENCIES = 100

def require_completed_scan(conn: psycopg.Connection,scan_id: int) -> dict:

    scan = get_scan(conn, scan_id)

    if scan is None:
        raise HTTPException(status_code=404,detail="Scan not found")

    if scan["status"] != "completed":
        raise HTTPException(status_code=409,detail="Reports require a completed scan")

    return scan

@router.post(
    "/projects/{project_id}/scans",
    response_model=ScanResponse,
    status_code=201
)
def create_scan_endpoint(project_id: int,file: UploadFile):

    # 1. Validate uploaded file
    filename, content = read_manifest_upload(file)

    # 2. Parse manifest
    parsed = parse_manifest(content.decode("utf-8-sig"))

    if parsed["errors"]:
        errors = [
            {
                "line": item["line"],
                "error": (
                    "Invalid requirement"
                    if item["error"].startswith("Invalid requirement:")
                    else item["error"]
                )
            }
            for item in parsed["errors"]
        ]

        raise HTTPException(
            status_code=422,
            detail={
                "message": "Manifest contains invalid dependencies",
                "errors": errors
            }
        )

    dependencies = parsed["dependencies"]

    if not dependencies:
        raise HTTPException(status_code=422,detail="Manifest contains no dependencies")

    if len(dependencies) > MAX_DEPENDENCIES:
        raise HTTPException(status_code=422,detail="Maximum 100 dependencies per scan")

    try:
        # 3. Verify project exists
        with get_connection() as conn:
            project = get_project(conn, project_id)

        if project is None:
            raise HTTPException(status_code=404,detail="Project not found")

        # 4. Execute existing scan service
        return run_scan(
            project_id=project_id,
            manifest_filename=filename,
            manifest_content=content,
            dependencies=dependencies
        )

    except HTTPException:
        raise

    except httpx.HTTPError as exc:
        logger.exception("External intelligence request failed")

        raise HTTPException(status_code=502,detail="External intelligence service unavailable"
        ) from exc

    except psycopg.OperationalError as exc:

        raise HTTPException(status_code=503,detail="Database unavailable"
        ) from exc

    except Exception as exc:
        logger.exception("Scan execution failed")
        raise HTTPException(status_code=500,detail="Scan execution failed"
        ) from exc

@router.get("/projects/{project_id}/scans",response_model=list[ScanDetailResponse])
def list_scans_endpoint(project_id: int,conn: DatabaseConnection):
    project = get_project(conn, project_id)

    if project is None:
        raise HTTPException(status_code=404,detail="Project not found")
    return list_project_scans(conn, project_id)

@router.get("/scans/{scan_id}",response_model=ScanDetailResponse)
def get_scan_endpoint(scan_id: int,conn: DatabaseConnection):
    scan = get_scan(conn, scan_id)

    if scan is None:
        raise HTTPException(status_code=404,detail="Scan not found")
    return scan

@router.get("/scans/{scan_id}/findings",response_model=FindingsPage)
def get_findings_endpoint(
    scan_id: int,
    conn: DatabaseConnection,

    risk_tier: Annotated[
        str | None,
        Query(min_length=1, max_length=32)
    ] = None,

    min_risk_score: Annotated[
        Decimal | None,
        Query(ge=0, le=100)
    ] = None,

    is_kev: bool | None = None,

    package_name: Annotated[
        str | None,
        Query(min_length=1, max_length=255)
    ] = None,

    sort_by: Literal[
        "risk_score",
        "cvss_score",
        "epss_score",
        "package_name"
    ] = "risk_score",

    sort_order: Literal[
        "asc", "desc"
    ] = "desc",

    limit: Annotated[
        int,
        Query(ge=1, le=100)
    ] = 50,

    offset: Annotated[
        int,
        Query(ge=0)
    ] = 0
):

    require_completed_scan(conn, scan_id)

    return list_scan_findings(
        conn,
        scan_id,
        risk_tier=risk_tier,
        min_risk_score=min_risk_score,
        is_kev=is_kev,
        package_name=package_name,
        sort_by=sort_by,
        sort_order=sort_order,
        limit=limit,
        offset=offset
    )

@router.get("/scans/{scan_id}/dependencies",response_model=list[ScanDependencyResponse])
def get_dependencies_endpoint(scan_id: int,conn: DatabaseConnection,outdated_only: bool = False):

    require_completed_scan(conn, scan_id)

    return list_scan_dependencies(conn,scan_id,outdated_only=outdated_only)

@router.get("/scans/{scan_id}/summary",response_model=ScanSummaryResponse)
def get_scan_summary_endpoint(scan_id: int,conn: DatabaseConnection):

    scan = get_scan(conn, scan_id)

    if scan is None:
        raise HTTPException(status_code=404,detail="Scan not found")

    if scan["status"] != "completed":
        raise HTTPException(status_code=409,detail="Analytics require a completed scan")

    return get_scan_summary(conn,scan_id)