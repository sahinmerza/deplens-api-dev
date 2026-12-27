def deduplicate_vulnerabilities(vulnerabilities: list[dict]) -> list[dict]:
    groups = []

    for vulnerability in vulnerabilities:

        identifiers = {
            vulnerability["id"],
            *(vulnerability.get("aliases") or [])
        }

        records = [vulnerability]
        remaining_groups = []

        for group in groups:

            if identifiers & group["identifiers"]:

                identifiers.update(group["identifiers"])
                records.extend(group["records"])

            else:
                remaining_groups.append(group)

        remaining_groups.append({
            "identifiers": identifiers,
            "records": records
        })

        groups = remaining_groups

    results = []

    for group in groups:

        identifiers = group["identifiers"]
        records = group["records"]

        advisory_id = min(record["id"] for record in records)

        results.append({
            "advisory_id": advisory_id,
            "aliases": sorted(identifiers - {advisory_id}),
            "cve_ids": sorted(
                identifier
                for identifier in identifiers
                if identifier.startswith("CVE-")
            ),
            "records": records
        })

    return sorted(
        results,
        key=lambda item: item["advisory_id"]
    )