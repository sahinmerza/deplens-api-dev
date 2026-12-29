import psycopg

from app.api.errors import (database_unavailable_handler,database_error_handler)

from app.api.projects import router as projects_router

from fastapi import FastAPI
from app.api.health import router as health_router

from app.api.scans import router as scans_router

app = FastAPI(
    title="DepLens API",
    description=(
        "Python dependency intelligence and "
        "vulnerability prioritization platform."
    ),
    version="0.1.0"
)

app.include_router(health_router)
app.include_router(projects_router)
app.include_router(scans_router)

app.add_exception_handler(psycopg.OperationalError,database_unavailable_handler)
app.add_exception_handler(psycopg.Error,database_error_handler)