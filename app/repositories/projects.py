from psycopg import Connection

#returns an existing project ID when a duplicate is encountered.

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

#explicitly creates a new project or returns None if the name already exists.

def create_project(
    conn: Connection,
    name: str,
    description: str | None = None
) -> dict | None:

    query = """
        INSERT INTO projects (name, description)
        VALUES (%s, %s)
        ON CONFLICT (name) DO NOTHING
        RETURNING id, name, description, created_at;
    """

    return conn.execute(query,(name, description)).fetchone()

def list_projects(conn: Connection) -> list[dict]:
    return conn.execute(
        """
        SELECT id, name, description, created_at
        FROM projects
        ORDER BY name;
        """
    ).fetchall()

def get_project(conn: Connection,project_id: int) -> dict | None:
    return conn.execute(
        """
        SELECT id, name, description, created_at
        FROM projects
        WHERE id = %s;
        """,
        (project_id,)
    ).fetchone()