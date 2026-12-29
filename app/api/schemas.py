from datetime import datetime
from typing import Annotated

from pydantic import Field, StringConstraints

from typing import Literal
from pydantic import BaseModel

from datetime import date, datetime

class HealthResponse(BaseModel):
    status: Literal["ok"]

class ReadinessResponse(BaseModel):
    status: Literal["ready"]
    database: Literal["connected"]

class ProjectCreate(BaseModel):
    name: Annotated[
        str,
        StringConstraints(strip_whitespace=True,min_length=1,max_length=255)
    ]

    description: str | None = Field(default=None,max_length=2000)

class ProjectResponse(BaseModel):
    id: int
    name: str
    description: str | None
    created_at: datetime

class ScanResponse(BaseModel):
    scan_id: int
    project_id: int
    manifest_hash: str
    status: Literal["completed"]
    dependency_count: int
    finding_count: int

class ScanDetailResponse(BaseModel):
    scan_id: int
    project_id: int
    manifest_filename: str
    manifest_hash: str

    status: Literal["pending","running","completed","failed"]

    scanned_at: datetime
    finished_at: datetime | None

    dependency_count: int
    finding_count: int

class FindingResponse(BaseModel):
    id: int
    scan_id: int

    package_name: str
    installed_version: str
    advisory_id: str

    cve_ids: list[str] | None
    aliases: list[str] | None

    summary: str | None
    severity: str | None

    cvss_score: float | None
    epss_score: float | None
    epss_score_date: date | None
    epss_cve_id: str | None

    is_kev: bool | None

    risk_score: float | None
    risk_tier: str
    risk_data_complete: bool | None

    fixed_versions: list[str] | None

    created_at: datetime


class FindingsPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[FindingResponse]


class ScanDependencyResponse(BaseModel):
    id: int
    scan_id: int
    package_name: str
    installed_version: str
    latest_version: str | None
    is_outdated: bool | None
    vulnerability_count: int

class RiskTierCount(BaseModel):
    risk_tier: str
    finding_count: int

class ScanSummaryResponse(BaseModel):
    scan_id: int

    dependency_count: int
    outdated_count: int
    unknown_outdated_count: int

    vulnerable_dependency_count: int
    finding_count: int

    kev_count: int
    kev_unknown_count: int

    high_risk_count: int

    incomplete_findings: int
    scored_findings: int

    average_risk_score: float | None
    max_risk_score: float | None

    risk_distribution: list[RiskTierCount]


class ScanTrendResponse(BaseModel):
    scan_id: int
    scanned_at: datetime

    dependency_count: int
    outdated_count: int

    finding_count: int
    high_risk_count: int
    kev_count: int

    average_risk_score: float | None