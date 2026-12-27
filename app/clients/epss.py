from decimal import Decimal
from datetime import date
from app.clients.http import request_with_retry

EPSS_BASE_URL = "https://api.first.org/data/v1/epss"


def get_epss_scores(
    cve_ids: list[str],
    chunk_size: int = 50
) -> list[dict]:

    if chunk_size <= 0:
        raise ValueError("Chunk size must be positive")

    cve_ids = list(dict.fromkeys(cve_ids))
    all_scores = []

    for i in range(0, len(cve_ids), chunk_size):

        chunk = cve_ids[i:i + chunk_size]

        response = request_with_retry(
            "GET",
            EPSS_BASE_URL,
            params={
                "cve": ",".join(chunk),
                "limit": len(chunk)
            },
            timeout=15.0
        )
        data = response.json()

        if data["status"] != "OK":
            raise RuntimeError("EPSS API returned an error")

        if int(data["total"]) != len(data["data"]):
            raise RuntimeError("Incomplete EPSS response")

        scores = [
            {
                "cve_id": item["cve"],
                "epss": Decimal(item["epss"]),
                "percentile": Decimal(item["percentile"]),
                "score_date": date.fromisoformat(item["date"])
            }
            for item in data["data"]
        ]

        all_scores.extend(scores)

    return all_scores