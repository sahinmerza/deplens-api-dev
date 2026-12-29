from typing import Annotated
from collections.abc import Generator

from fastapi import Depends
from psycopg import Connection

from app.db import get_connection

def get_db() -> Generator[Connection, None, None]:
    with get_connection() as conn:
        yield conn

DatabaseConnection = Annotated[Connection,Depends(get_db, scope="function")]