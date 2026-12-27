from datetime import date
from app.clients.http import request_with_retry

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/"
    "feeds/known_exploited_vulnerabilities.json"
)


def get_kev_catalog() -> list[dict]:

    response = request_with_retry(
        "GET",
        KEV_URL,
        timeout=30.0,
        follow_redirects=True
    )
    data = response.json()

    vulnerabilities = data["vulnerabilities"]

    if data["count"] != len(vulnerabilities):
        raise RuntimeError("Incomplete KEV catalog")

    return [
        {
            "cve_id": item["cveID"],
            "vendor_project": item["vendorProject"],
            "product": item["product"],
            "vulnerability_name": item["vulnerabilityName"],
            "date_added": date.fromisoformat(item["dateAdded"]),
            "due_date": date.fromisoformat(item["dueDate"]),
            "required_action": item["requiredAction"]
        }
        for item in vulnerabilities
    ]

def extract_kev_ids(catalog: list[dict]) -> set[str]:
    return {item["cve_id"] for item in catalog}