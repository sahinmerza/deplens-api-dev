from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

def parse_requirement(line: str) -> dict:
    line = line.strip()

    try:
        req = Requirement(line)
    except InvalidRequirement as exc:
        raise ValueError(f"Invalid requirement: {line}") from exc

    if req.url is not None:
        raise ValueError("Direct URLs are not supported")

    if req.marker is not None:
         raise ValueError("Conditional dependencies are not supported")

    specifiers = list(req.specifier)

    if len(specifiers) != 1:
        raise ValueError("Exactly one version constraint is required")

    spec = specifiers[0]

    if spec.operator != "==" or "*" in spec.version:
        raise ValueError("An exact pinned version is required")

    try:
        Version(spec.version)
    except InvalidVersion as exc:
        raise ValueError("Invalid package version") from exc

    return {
         "name": canonicalize_name(req.name),
         "version": spec.version
    }
    
def parse_manifest(content: str) -> dict:
    dependencies = []
    errors = []
    seen = {}

    for line_number, line in enumerate(content.splitlines(), start=1):
        line = line.strip()

        if not line or line.startswith("#"):
            continue

        try:
            dependency = parse_requirement(line)

            name = dependency["name"]
            version = dependency["version"]

            if name in seen:
                if seen[name] != version:
                    raise ValueError(
                        f"Conflicting versions for {name}: "
                        f"{seen[name]} and {version}"
                    )

                continue

            seen[name] = version
            dependencies.append(dependency)

        except ValueError as exc:
            errors.append({
                "line": line_number,
                "requirement": line,
                "error": str(exc)
            })

    return {
        "dependencies": dependencies,
        "errors": errors
    }

def parse_manifest_file(filepath: str) -> dict:
    with open(filepath, encoding="utf-8") as file:
        content = file.read()
    return parse_manifest(content)