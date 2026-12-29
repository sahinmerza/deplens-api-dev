from fastapi import APIRouter, HTTPException, status

from app.api.dependencies import DatabaseConnection

from app.api.schemas import (ProjectCreate,ProjectResponse)

from app.repositories.projects import (create_project,list_projects,get_project)

from typing import Annotated

from fastapi import Query

from app.api.schemas import ScanTrendResponse
from app.repositories.analytics import get_project_trends

router = APIRouter(prefix="/projects",tags=["Projects"])

@router.post(
    "",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED
)
def create_project_endpoint(project: ProjectCreate,conn: DatabaseConnection):
    result = create_project(conn,project.name,project.description)

    if result is None:
        raise HTTPException(status_code=409,detail="Project name already exists")
    return result

@router.get(
    "",
    response_model=list[ProjectResponse]
)
def list_projects_endpoint(conn: DatabaseConnection):
    return list_projects(conn)

@router.get(
    "/{project_id}",
    response_model=ProjectResponse
)
def get_project_endpoint(project_id: int,conn: DatabaseConnection):
    project = get_project(conn, project_id)

    if project is None:
        raise HTTPException(status_code=404,detail="Project not found")
    return project

@router.get("/{project_id}/trends",response_model=list[ScanTrendResponse])
def get_project_trends_endpoint(
    project_id: int,
    conn: DatabaseConnection,

    limit: Annotated[int,Query(ge=1, le=100)] = 30
):

    project = get_project(conn,project_id)

    if project is None:
        raise HTTPException(status_code=404,detail="Project not found")

    return get_project_trends(conn,project_id,limit=limit)