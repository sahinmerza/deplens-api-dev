import httpx
from packaging.utils import canonicalize_name

PYPI_BASE_URL = "https://pypi.org/pypi"


def get_package_metadata(package_name: str) -> dict:
    name = canonicalize_name(package_name)

    url = f"{PYPI_BASE_URL}/{name}/json"

    response = httpx.get(url, timeout=10.0)
    response.raise_for_status()

    data = response.json()
    info = data["info"]

    return {
        "ecosystem": "PyPI",
        "name": name,
        "latest_version": info["version"],
        "summary": info.get("summary"),
    }

from packaging.version import Version
def is_outdated(installed_version: str, latest_version: str) -> bool:
    return Version(installed_version) < Version(latest_version)