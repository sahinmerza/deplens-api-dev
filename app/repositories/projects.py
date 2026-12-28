from psycopg import Connection

def get_or_create_project(
    conn: Connection,
    name: str,
    description: str | None = None
) -> int:

    query = """
        INSERT INTO projects (name, description)
        VALUES (%s, %s)
        ON CONFLICT (name)
        DO UPDATE SET name = EXCLUDED.name
        RETURNING id;
    """

    result = conn.execute(
        query,
        (name, description)
    ).fetchone()

    return result["id"]