from app.clients.osv import query_vulnerabilities
from app.services.severity import (extract_cvss_score,classify_cvss)

vulnerabilities = query_vulnerabilities("requests","2.31.0")

for vuln in vulnerabilities:

    score = extract_cvss_score(vuln)

    print({
        "advisory_id": vuln["id"],
        "cvss_score": score,
        "severity": classify_cvss(score)
    })