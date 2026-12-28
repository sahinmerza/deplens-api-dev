from psycopg import Connection

def create_scan(
    conn: Connection,
    project_id: int,
    manifest_filename: str,
    manifest_hash: str
) -> int:

    query = """
        INSERT INTO scans (
            project_id,
            manifest_filename,
            manifest_hash,
            status
        )
        VALUES (%s, %s, %s, 'running')
        RETURNING id;
    """

    result = conn.execute(
        query,
        (
            project_id,
            manifest_filename,
            manifest_hash
        )
    ).fetchone()

    return result["id"]


def complete_scan(conn: Connection,scan_id: int) -> None:

    conn.execute(
        """
        UPDATE scans
        SET status = 'completed',
            finished_at = NOW(),
            error_message = NULL
        WHERE id = %s
          AND status = 'running';
        """,
        (scan_id,)
    )


def fail_scan(conn: Connection,scan_id: int,error_message: str) -> None:

    conn.execute(
        """
        UPDATE scans
        SET status = 'failed',
            finished_at = NOW(),
            error_message = %s
        WHERE id = %s
          AND status = 'running';
        """,
        (error_message, scan_id)
    )

def insert_scan_dependencies(conn: Connection,scan_id: int,dependencies: list[dict]) -> int:

    if not dependencies:
        return 0

    query = """
        INSERT INTO scan_dependencies (
            scan_id,
            package_name,
            installed_version,
            latest_version,
            is_outdated
        )
        VALUES (
            %(scan_id)s,
            %(name)s,
            %(installed_version)s,
            %(latest_version)s,
            %(is_outdated)s
        );
    """

    records = [
        {**dependency, "scan_id": scan_id}
        for dependency in dependencies
    ]

    with conn.cursor() as cur:
        cur.executemany(query, records)

    return len(records)

def insert_scan_findings(conn: Connection,scan_id: int,findings: list[dict]) -> int:

    if not findings:
        return 0

    query = """
        INSERT INTO scan_findings (
            scan_id,
            package_name,
            installed_version,
            advisory_id,
            cve_ids,
            aliases,
            summary,
            severity,
            risk_score,
            risk_tier,
            risk_data_complete,
            fixed_versions,
            is_kev,
            cvss_score,
            epss_score,
            epss_score_date,
            epss_cve_id
        )
        VALUES (
            %(scan_id)s,
            %(package_name)s,
            %(installed_version)s,
            %(advisory_id)s,
            %(cve_ids)s,
            %(aliases)s,
            %(summary)s,
            %(severity)s,
            %(risk_score)s,
            %(risk_tier)s,
            %(risk_data_complete)s,
            %(fixed_versions)s,
            %(is_kev)s,
            %(cvss_score)s,
            %(epss_score)s,
            %(epss_score_date)s,
            %(epss_cve_id)s
        );
    """

    records = [
        {**finding, "scan_id": scan_id}
        for finding in findings
    ]

    with conn.cursor() as cur:
        cur.executemany(query, records)

    return len(records)

def get_tracked_cve_ids(conn: Connection) -> list[str]:

    query = """
        WITH latest_scans AS (
            SELECT DISTINCT ON (project_id)
                id
            FROM scans
            WHERE status = 'completed'
            ORDER BY project_id, scanned_at DESC, id DESC
        )

        SELECT DISTINCT c.cve_id
        FROM scan_findings AS f

        JOIN latest_scans AS s
            ON f.scan_id = s.id

        CROSS JOIN LATERAL
            UNNEST(f.cve_ids) AS c(cve_id)

        WHERE c.cve_id IS NOT NULL

        ORDER BY c.cve_id;
    """

    records = conn.execute(query).fetchall()

    return [record["cve_id"] for record in records]