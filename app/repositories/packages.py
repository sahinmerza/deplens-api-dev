from psycopg import Connection

def upsert_package(conn: Connection,package: dict) -> int:

    query = """
        INSERT INTO packages (
            ecosystem,
            name,
            latest_version,
            summary
        )
        VALUES (
            %(ecosystem)s,
            %(name)s,
            %(latest_version)s,
            %(summary)s
        )
        ON CONFLICT (ecosystem, name)
        DO UPDATE SET
            latest_version = EXCLUDED.latest_version,
            summary = EXCLUDED.summary,
            updated_at = NOW()
        RETURNING id;
    """

    result = conn.execute(query, package).fetchone()

    return result["id"]

def get_package(conn: Connection,ecosystem: str,name: str) -> dict | None:
    query = """
        SELECT *
        FROM packages
        WHERE ecosystem = %s
          AND name = %s;
    """
    return conn.execute(query,(ecosystem, name)).fetchone()