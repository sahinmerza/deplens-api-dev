from app.clients.osv import query_vulnerabilities
from app.services.deduplication import (deduplicate_vulnerabilities)
from app.services.remediation import (extract_fixed_versions)

package = "requests"
version = "2.31.0"

vulnerabilities = query_vulnerabilities(package, version)

groups = deduplicate_vulnerabilities(vulnerabilities)

print("Original advisories:", len(vulnerabilities))
print("Unique vulnerabilities:", len(groups))

for group in groups:

    fixed_versions = extract_fixed_versions(group["records"],package,version)

    print({
        "advisory_id": group["advisory_id"],
        "cve_ids": group["cve_ids"],
        "fixed_versions": fixed_versions
    })