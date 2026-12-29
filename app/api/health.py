import psycopg
from fastapi import APIRouter, HTTPException

from app.db import get_connection

from app.api.schemas import (HealthResponse,ReadinessResponse)

router = APIRouter(prefix="/health",tags=["Health"])

@router.get("",response_model=HealthResponse)
def health_check():
    return {"status": "ok"}

#Registers the function below it as an HTTP GET endpoint.
@router.get("/ready",response_model=ReadinessResponse)
def readiness_check():
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1;")
    except psycopg.Error:
        raise HTTPException(status_code=503,detail="Database unavailable")
    return {"status": "ready","database": "connected"}