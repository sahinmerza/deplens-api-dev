from psycopg import Connection

def upsert_epss_scores(conn: Connection,scores: list[dict]) -> int:

    if not scores:
        return 0

    query = """
        INSERT INTO epss_scores (
            cve_id,
            score_date,
            epss,
            percentile
        )
        VALUES (
            %(cve_id)s,
            %(score_date)s,
            %(epss)s,
            %(percentile)s
        )
        ON CONFLICT (cve_id, score_date)
        DO UPDATE SET
            epss = EXCLUDED.epss,
            percentile = EXCLUDED.percentile;
    """

    with conn.cursor() as cur:
        cur.executemany(query, scores)

    return len(scores)

def get_latest_epss_score(conn: Connection,cve_id: str) -> dict | None:

    query = """
        SELECT *
        FROM epss_scores
        WHERE cve_id = %s
        ORDER BY score_date DESC
        LIMIT 1;
    """

    return conn.execute(query,(cve_id,)).fetchone()