from packaging.version import Version, InvalidVersion
from packaging.utils import canonicalize_name


def extract_fixed_versions(
    vulnerabilities: list[dict],
    package_name: str,
    installed_version: str
) -> list[str]:

    installed = Version(installed_version)
    package_name = canonicalize_name(package_name)

    fixed_versions = set()

    for vulnerability in vulnerabilities:

        for affected in vulnerability.get("affected") or []:

            package = affected.get("package") or {}

            if package.get("ecosystem") != "PyPI":
                continue

            if canonicalize_name(package.get("name", "")) != package_name:
                continue

            for version_range in affected.get("ranges") or []:

                if version_range.get("type") != "ECOSYSTEM":
                    continue

                events = version_range.get("events") or []

                # Only handle explicit introduced/fixed ranges.
                if any(
                    "limit" in event or "last_affected" in event
                    for event in events
                ):
                    continue

                try:
                    parsed_events = []

                    for event in events:

                        if "introduced" in event:

                            value = event["introduced"]

                            parsed_events.append((
                                None if value == "0"
                                else Version(value),
                                "introduced"
                            ))

                        elif "fixed" in event:

                            parsed_events.append((
                                Version(event["fixed"]),
                                "fixed"
                            ))

                    parsed_events.sort(
                        key=lambda event: (
                            event[0] is not None,
                            event[0],
                            event[1] == "introduced"
                        )
                    )

                except InvalidVersion:
                    continue

                active_range = False
                introduced = None

                for version, event_type in parsed_events:

                    if event_type == "introduced":

                        introduced = version
                        active_range = True

                    elif event_type == "fixed":

                        if active_range and (
                            introduced is None
                            or installed >= introduced
                        ) and installed < version:

                            fixed_versions.add(version)

                        active_range = False

    return [str(version) for version in sorted(fixed_versions)]