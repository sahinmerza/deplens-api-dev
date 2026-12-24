import psycopg
from psycopg.rows import dict_row

from app.config import DATABASE_URL


def get_connection():
    return psycopg.connect(
        DATABASE_URL,
        row_factory=dict_row,
        connect_timeout=5
    )

def get_tables():
    with get_connection() as conn:
        result = conn.execute(
            """
            SELECT tablename
            FROM pg_tables
            WHERE schemaname = 'public'
            ORDER BY tablename;
            """
        ).fetchall()

        return result

def get_projects():
    with get_connection() as conn:
        result = conn.execute(
            """
            SELECT *
            FROM projects
            ORDER BY name;
            """
        ).fetchall()

        return result
