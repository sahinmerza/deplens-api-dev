from pprint import pprint
from app.services.scanner import scan_dependencies


dependencies = [
    {"name": "requests", "version": "2.31.0"},
    {"name": "flask", "version": "2.0.0"},
    {"name": "urllib3", "version": "1.26.5"}
]

result = scan_dependencies(dependencies)

print("\n=== DEPENDENCIES ===")
pprint(result["dependencies"])

print("\n=== PRIORITIZED FINDINGS ===")

for finding in result["findings"]:

    pprint({
        "package": finding["package_name"],
        "advisory_id": finding["advisory_id"],
        "cvss": finding["cvss_score"],
        "epss": finding["epss_score"],
        "kev": finding["is_kev"],
        "risk": finding["risk_score"],
        "tier": finding["risk_tier"],
        "fixed_versions": finding["fixed_versions"]
    })

print("\nDependencies scanned:", len(result["dependencies"]))
print("Unique findings:", len(result["findings"]))