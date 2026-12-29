from datetime import datetime
from typing import Annotated

from pydantic import Field, StringConstraints

from typing import Literal
from pydantic import BaseModel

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