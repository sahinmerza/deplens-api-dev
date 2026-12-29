from psycopg import Connection

def get_scan_summary(conn: Connection,scan_id: int) -> dict:
    dependency_stats = conn.execute(
        """
        SELECT
            COUNT(*) AS dependency_count,

            COUNT(*) FILTER (
                WHERE is_outdated IS TRUE
            ) AS outdated_count,

            COUNT(*) FILTER (
                WHERE is_outdated IS NULL
            ) AS unknown_outdated_count

        FROM scan_dependencies
        WHERE scan_id = %s;
        """,
        (scan_id,)
    ).fetchone()

    finding_stats = conn.execute(
        """
        SELECT
            COUNT(*) AS finding_count,

            COUNT(DISTINCT package_name)
                AS vulnerable_dependency_count,

            COUNT(*) FILTER (
                WHERE is_kev IS TRUE
            ) AS kev_count,

            COUNT(*) FILTER (
                WHERE is_kev IS NULL
            ) AS kev_unknown_count,

            COUNT(*) FILTER (
                WHERE risk_tier IN ('HIGH', 'CRITICAL')
            ) AS high_risk_count,

            COUNT(*) FILTER (
                WHERE risk_data_complete IS NOT TRUE
            ) AS incomplete_findings,

            COUNT(risk_score) AS scored_findings,

            ROUND(AVG(risk_score), 2)
                AS average_risk_score,

            MAX(risk_score) AS max_risk_score

        FROM scan_findings
        WHERE scan_id = %s;
        """,
        (scan_id,)
    ).fetchone()

    risk_distribution = conn.execute(
        """
        SELECT
            risk_tier,
            COUNT(*) AS finding_count

        FROM scan_findings
        WHERE scan_id = %s

        GROUP BY risk_tier

        ORDER BY finding_count DESC, risk_tier;
        """,
        (scan_id,)
    ).fetchall()

    return {
        "scan_id": scan_id,
        **dependency_stats,
        **finding_stats,
        "risk_distribution": risk_distribution
    }

def get_project_trends(conn: Connection,project_id: int,limit: int = 30) -> list[dict]:
    query = """
        WITH recent_scans AS (

            SELECT
                id,
                scanned_at

            FROM scans

            WHERE project_id = %s
              AND status = 'completed'

            ORDER BY scanned_at DESC, id DESC

            LIMIT %s
        )

        SELECT
            s.id AS scan_id,
            s.scanned_at,

            d.dependency_count,
            d.outdated_count,

            f.finding_count,
            f.high_risk_count,
            f.kev_count,
            f.average_risk_score

        FROM recent_scans AS s

        CROSS JOIN LATERAL (

            SELECT
                COUNT(*) AS dependency_count,

                COUNT(*) FILTER (
                    WHERE is_outdated IS TRUE
                ) AS outdated_count

            FROM scan_dependencies

            WHERE scan_id = s.id

        ) AS d

        CROSS JOIN LATERAL (

            SELECT
                COUNT(*) AS finding_count,

                COUNT(*) FILTER (
                    WHERE risk_tier IN ('HIGH', 'CRITICAL')
                ) AS high_risk_count,

                COUNT(*) FILTER (
                    WHERE is_kev IS TRUE
                ) AS kev_count,

                ROUND(AVG(risk_score), 2)
                    AS average_risk_score

            FROM scan_findings

            WHERE scan_id = s.id

        ) AS f

        ORDER BY s.scanned_at ASC, s.id ASC;
    """

    return conn.execute(query,(project_id, limit)).fetchall()