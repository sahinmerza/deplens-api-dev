from app.clients.epss import get_epss_scores
from pprint import pprint

cve_ids = [
    "CVE-2024-35195",
    "CVE-2023-32681",
    "CVE-2024-35195"
]

scores = get_epss_scores(cve_ids, chunk_size=1)

pprint(scores)
print("Records retrieved:", len(scores))