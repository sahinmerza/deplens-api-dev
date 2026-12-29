import logging

import psycopg

from fastapi import Request
from fastapi.responses import JSONResponse

logger = logging.getLogger(__name__)


async def database_unavailable_handler(request: Request,exc: psycopg.OperationalError):

    logger.error("Database connection or operational failure")

    return JSONResponse(status_code=503,content={"detail": "Database unavailable"})

async def database_error_handler(request: Request,exc: psycopg.Error):
    logger.error("Database operation failed: %s",type(exc).__name__)

    return JSONResponse(status_code=500,content={"detail": "Database operation failed"})