from decimal import Decimal

from packaging.utils import canonicalize_name
from psycopg import Connection

def list_scan_findings(
    conn: Connection,
    scan_id: int,
    *,
    risk_tier: str | None = None,
    min_risk_score: Decimal | None = None,
    is_kev: bool | None = None,
    package_name: str | None = None,
    sort_by: str = "risk_score",
    sort_order: str = "desc",
    limit: int = 50,
    offset: int = 0
) -> dict:

    conditions = ["scan_id = %s"]
    params = [scan_id]

    if risk_tier is not None:
        conditions.append("risk_tier = %s")
        params.append(risk_tier.strip().upper())

    if min_risk_score is not None:
        conditions.append("risk_score >= %s")
        params.append(min_risk_score)

    if is_kev is not None:
        conditions.append("is_kev = %s")
        params.append(is_kev)

    if package_name is not None:
        conditions.append("package_name = %s")
        params.append(canonicalize_name(package_name.strip()) )

    where_clause = " AND ".join(conditions)

    # Restrict sorting to approved SQL identifiers

    allowed_columns = {
        "risk_score": "risk_score",
        "cvss_score": "cvss_score",
        "epss_score": "epss_score",
        "package_name": "package_name"
    }

    allowed_orders = {"asc": "ASC", "desc": "DESC"}

    if sort_by not in allowed_columns:
        raise ValueError("Invalid sort column")

    if sort_order not in allowed_orders:
        raise ValueError("Invalid sort order")

    column = allowed_columns[sort_by]
    direction = allowed_orders[sort_order]

    count_query = f"""
        SELECT COUNT(*) AS total
        FROM scan_findings
        WHERE {where_clause};
    """

    total = conn.execute(count_query,params).fetchone()["total"]

    query = f"""
        SELECT *
        FROM scan_findings
        WHERE {where_clause}
        ORDER BY {column} {direction} NULLS LAST,
                 id ASC
        LIMIT %s
        OFFSET %s;
    """

    findings = conn.execute(query,params + [limit, offset]).fetchall()

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": findings
    }

def list_scan_dependencies(conn: Connection,scan_id: int,outdated_only: bool = False) -> list[dict]:

    query = """
        SELECT
            d.*,

            (
                SELECT COUNT(*)
                FROM scan_findings AS f
                WHERE f.scan_id = d.scan_id
                  AND f.package_name = d.package_name
            ) AS vulnerability_count

        FROM scan_dependencies AS d
        WHERE d.scan_id = %s
    """

    if outdated_only:
        query += " AND d.is_outdated = TRUE"

    query += " ORDER BY d.package_name;"

    return conn.execute(query,(scan_id,)).fetchall()