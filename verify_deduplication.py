from app.clients.osv import query_vulnerabilities
from app.services.deduplication import (deduplicate_vulnerabilities)

vulnerabilities = query_vulnerabilities("requests","2.31.0")

unique_vulnerabilities = deduplicate_vulnerabilities(vulnerabilities)

print("Original advisories:", len(vulnerabilities))
print("Unique vulnerabilities:", len(unique_vulnerabilities))

for item in unique_vulnerabilities:

    print({
        "advisory_id": item["advisory_id"],
        "aliases": item["aliases"],
        "cve_ids": item["cve_ids"],
        "merged_records": len(item["records"])
    })