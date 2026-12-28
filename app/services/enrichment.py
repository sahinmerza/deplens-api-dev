from packaging.utils import canonicalize_name

from app.services.severity import (extract_cvss_score,classify_cvss)

from app.services.risk import (calculate_risk_score,classify_risk,has_complete_risk_data)

from app.services.remediation import extract_fixed_versions


def enrich_vulnerability(
    group: dict,
    package_name: str,
    installed_version: str,
    epss_by_cve: dict[str, dict],
    kev_ids: set[str]
) -> dict:

    records = group["records"]
    cve_ids = group["cve_ids"]

    cvss_scores = []

    for record in records:

        score = extract_cvss_score(record)

        if score is not None:
            cvss_scores.append(score)

        for affected in record.get("affected") or []:

            package = affected.get("package") or {}

            if (
                package.get("ecosystem") == "PyPI"
                and canonicalize_name(
                    package.get("name", "")
                ) == canonicalize_name(package_name)
            ):
                score = extract_cvss_score(affected)

                if score is not None:
                    cvss_scores.append(score)

    cvss_score = max(cvss_scores, default=None)

    matching_epss = [
        epss_by_cve[cve_id]
        for cve_id in cve_ids
        if cve_id in epss_by_cve
    ]

    selected_epss = max(
        matching_epss,
        key=lambda item: (item["epss"],item["score_date"],item["cve_id"]),default=None)

    epss_score = (
        selected_epss["epss"]
        if selected_epss is not None else None
    )

    epss_score_date = (
        selected_epss["score_date"]
        if selected_epss is not None else None
    )

    epss_cve_id = (
        selected_epss["cve_id"]
        if selected_epss is not None
        else None
    )

    is_kev = (
        any(cve_id in kev_ids for cve_id in cve_ids)
        if cve_ids else None
    )

    is_complete = (
        has_complete_risk_data(cvss_score, epss_score, is_kev)
        and len(matching_epss) == len(cve_ids)
    )

    risk_score = calculate_risk_score(cvss_score,epss_score,is_kev)

    primary = next(
        record for record in records
        if record["id"] == group["advisory_id"]
    )

    return {
        "package_name": package_name,
        "installed_version": installed_version,
        "advisory_id": group["advisory_id"],
        "aliases": group["aliases"],
        "cve_ids": cve_ids,
        "summary": primary.get("summary"),
        "cvss_score": cvss_score,
        "severity": classify_cvss(cvss_score),
        "epss_score": epss_score,
        "epss_score_date": epss_score_date,
        "is_kev": is_kev,
        "risk_score": risk_score,
        "risk_tier": classify_risk(risk_score,is_complete=is_complete,is_kev=is_kev),
        "risk_data_complete": is_complete,
        "fixed_versions": extract_fixed_versions(records,package_name,installed_version),
        "epss_cve_id": epss_cve_id,
    }