from packaging.utils import canonicalize_name
from packaging.version import Version

from app.clients.pypi import (get_package_metadata,is_outdated)

from app.clients.osv import (
    query_vulnerabilities_batch,
    extract_advisory_ids,
    get_vulnerability_details
)

from app.clients.epss import get_epss_scores

from app.clients.kev import (get_kev_catalog,extract_kev_ids)

from app.services.deduplication import (deduplicate_vulnerabilities)

from app.services.enrichment import enrich_vulnerability


def scan_dependencies(dependencies: list[dict], *, include_intelligence: bool = False) -> dict:

    normalized = []
    seen = set()

    for dep in dependencies:

        name = canonicalize_name(dep["name"])
        version = dep["version"]

        key = (name, Version(version))

        if key not in seen:
            normalized.append({"name": name,"version": version})
            seen.add(key)

    if not normalized:
        result = {"dependencies": [],"findings": []}

        if include_intelligence:
            result["intelligence"] = {
                "packages": [],
                "vulnerabilities": [],
                "epss_scores": [],
                "kev_catalog": None
            }

        return result

    # 1. Retrieve vulnerability references
    batch_results = query_vulnerabilities_batch(normalized)

    # 2. Retrieve each unique advisory once
    advisory_ids = extract_advisory_ids(batch_results)

    details_by_id = {
        advisory_id: get_vulnerability_details(advisory_id)
        for advisory_id in sorted(advisory_ids)
    }

    # 3. Deduplicate vulnerabilities per dependency
    grouped_dependencies = []
    all_cve_ids = set()

    for dep, result in zip(normalized, batch_results, strict=True):

        records = [
            details_by_id[vuln["id"]]
            for vuln in result.get("vulns", [])
            if not details_by_id[vuln["id"]].get("withdrawn")
        ]

        groups = deduplicate_vulnerabilities(records)

        grouped_dependencies.append((dep, groups))

        for group in groups:
            all_cve_ids.update(group["cve_ids"])

    # 4. Retrieve exploitation intelligence
    epss_by_cve = {}
    epss_records = []

    kev_ids = set()
    kev_catalog = None

    if all_cve_ids:
        epss_records = get_epss_scores(sorted(all_cve_ids))

        epss_by_cve = {item["cve_id"]: item for item in epss_records}

        kev_catalog = get_kev_catalog()
        kev_ids = extract_kev_ids(kev_catalog)

    # 5. Enrich dependencies and vulnerabilities
    package_results = []
    findings = []
    metadata_cache = {}

    for dep, groups in grouped_dependencies:

        name = dep["name"]
        version = dep["version"]

        if name not in metadata_cache:
            metadata_cache[name] = get_package_metadata(name)

        metadata = metadata_cache[name]
        latest_version = metadata["latest_version"]

        package_results.append({
            "name": name,
            "installed_version": version,
            "latest_version": latest_version,
            "is_outdated": is_outdated(version, latest_version),
            "vulnerability_count": len(groups)
        })

        for group in groups:

            finding = enrich_vulnerability(
                group,
                name,
                version,
                epss_by_cve,
                kev_ids
            )

            findings.append(finding)

    # 6. Sort by numerical risk score
    findings.sort(
        key=lambda finding: (
            finding["risk_score"]
            if finding["risk_score"] is not None
            else -1
        ),
        reverse=True
    )

    result = {"dependencies": package_results,"findings": findings}

    if include_intelligence:
        result["intelligence"] = {
            "packages": list(metadata_cache.values()),
            "vulnerabilities": [
                record
                for record in details_by_id.values()
                if not record.get("withdrawn")
            ],
            "epss_scores": epss_records,
            "kev_catalog": kev_catalog
        }

    return result