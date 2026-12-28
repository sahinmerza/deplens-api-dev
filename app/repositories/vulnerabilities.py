from psycopg import Connection

def upsert_vulnerability(conn: Connection,vulnerability: dict) -> int:

    query = """
        INSERT INTO vulnerabilities (
            advisory_id,
            source,
            severity,
            cvss_score,
            summary,
            details,
            published_at
        )
        VALUES (
            %(advisory_id)s,
            %(source)s,
            %(severity)s,
            %(cvss_score)s,
            %(summary)s,
            %(details)s,
            %(published_at)s
        )
        ON CONFLICT (advisory_id)
        DO UPDATE SET
            source = EXCLUDED.source,
            severity = EXCLUDED.severity,
            cvss_score = EXCLUDED.cvss_score,
            summary = EXCLUDED.summary,
            details = EXCLUDED.details,
            published_at = EXCLUDED.published_at,
            updated_at = NOW()
        RETURNING id;
    """

    result = conn.execute(query,vulnerability).fetchone()
    return result["id"]


def upsert_aliases(conn: Connection,vulnerability_id: int, aliases: list[dict]) -> None:

    if not aliases:
        return

    query = """
        INSERT INTO vulnerability_aliases (
            vulnerability_id,
            alias_id,
            alias_type
        )
        VALUES (%s, %s, %s)
        ON CONFLICT (vulnerability_id, alias_id)
        DO UPDATE SET
            alias_type = EXCLUDED.alias_type;
    """

    parameters = [
        (
            vulnerability_id,
            alias["alias_id"],
            alias["alias_type"]
        )
        for alias in aliases
    ]

    with conn.cursor() as cur:
        cur.executemany(query, parameters)

def save_vulnerability(conn: Connection,vulnerability: dict,aliases: list[dict]) -> int:

    vulnerability_id = upsert_vulnerability(conn,vulnerability)
    upsert_aliases(conn,vulnerability_id,aliases)

    return vulnerability_id