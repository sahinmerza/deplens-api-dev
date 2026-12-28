from psycopg import Connection

def upsert_kev_catalog(conn: Connection,catalog: list[dict]) -> int:

    if not catalog:
        return 0

    query = """
        INSERT INTO kev_catalog (
            cve_id,
            vendor_project,
            product,
            vulnerability_name,
            date_added,
            due_date,
            required_action
        )
        VALUES (
            %(cve_id)s,
            %(vendor_project)s,
            %(product)s,
            %(vulnerability_name)s,
            %(date_added)s,
            %(due_date)s,
            %(required_action)s
        )
        ON CONFLICT (cve_id)
        DO UPDATE SET
            vendor_project = EXCLUDED.vendor_project,
            product = EXCLUDED.product,
            vulnerability_name = EXCLUDED.vulnerability_name,
            date_added = EXCLUDED.date_added,
            due_date = EXCLUDED.due_date,
            required_action = EXCLUDED.required_action,
            updated_at = NOW();
    """

    with conn.cursor() as cur:
        cur.executemany(query, catalog)

    return len(catalog)


def get_kev_ids(conn: Connection) -> set[str]:

    records = conn.execute(
        "SELECT cve_id FROM kev_catalog;"
    ).fetchall()

    return {
        record["cve_id"]
        for record in records
    }

def sync_kev_catalog(conn: Connection,catalog: list[dict]) -> int:

    if not catalog:
        raise ValueError("Refusing to synchronize an empty KEV catalog")

    count = upsert_kev_catalog(conn, catalog)

    cve_ids = [item["cve_id"]for item in catalog]

    conn.execute(
        """
        DELETE FROM kev_catalog
        WHERE NOT (cve_id = ANY(%s));
        """,
        (cve_ids,)
    )

    return count
