import json

import httpx
import pytest

from dashboard.api_client import (DepLensAPI,APIError)

def test_get_projects():

    def handler(request):

        assert request.method == "GET"
        assert request.url.path == "/projects"

        return httpx.Response(
            200,
            json=[{
                "id": 1,
                "name": "Test Project"
            }]
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    projects = api.get_projects()

    assert len(projects) == 1
    assert projects[0]["id"] == 1

def test_create_project():

    def handler(request):

        assert request.method == "POST"

        assert json.loads(request.content) == {
            "name": "Test Project",
            "description": None
        }

        return httpx.Response(
            201,
            json={
                "id": 1,
                "name": "Test Project"
            }
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    project = api.create_project("Test Project")

    assert project["id"] == 1

def test_api_conflict():

    def handler(request):

        return httpx.Response(
            409,
            json={
                "detail": "Project name already exists"
            }
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(APIError) as exc:
        api.create_project("Existing Project")

    assert exc.value.status_code == 409
    assert exc.value.detail == "Project name already exists"

def test_connection_failure():

    def handler(request):

        raise httpx.ConnectError(
            "Simulated connection failure",
            request=request
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(APIError):
        api.get_projects()

def test_get_project_scans():

    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/projects/1/scans"

        return httpx.Response(
            200,
            json=[{"scan_id": 3,"status": "completed"}]
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    scans = api.get_project_scans(1)

    assert scans[0]["scan_id"] == 3

def test_upload_manifest():

    def handler(request):

        assert request.method == "POST"
        assert request.url.path == "/projects/1/scans"
        assert request.headers["content-type"].startswith("multipart/form-data")

        assert b"requests==2.31.0" in request.content
        assert b"requirements.txt" in request.content

        return httpx.Response(
            201,
            json={"scan_id": 4,"status": "completed"}
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    result = api.run_scan(1,"requirements.txt",b"requests==2.31.0")

    assert result["scan_id"] == 4

def test_invalid_manifest_response():

    detail = {
        "message": "Manifest contains invalid dependencies",
        "errors": [{
            "line": 1,
            "error": "An exact pinned version is required"
        }]
    }

    def handler(request):
        return httpx.Response(422,json={"detail": detail})

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    with pytest.raises(APIError) as exc:
        api.run_scan(1,"requirements.txt",b"requests>=2.31.0")

    assert exc.value.status_code == 422
    assert exc.value.detail == detail

def test_get_scan_summary():
    def handler(request):

        assert request.method == "GET"
        assert request.url.path == "/scans/3/summary"

        return httpx.Response(
            200,
            json={
                "dependency_count": 2,
                "finding_count": 13,
                "max_risk_score": None
            }
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    result = api.get_scan_summary(3)

    assert result["dependency_count"] == 2
    assert result["finding_count"] == 13
    assert result["max_risk_score"] is None

def test_get_outdated_dependencies():

    def handler(request):

        assert request.method == "GET"
        assert request.url.path == "/scans/3/dependencies"
        assert request.url.params["outdated_only"] == "true"

        return httpx.Response(
            200,
            json=[{
                "package_name": "requests",
                "is_outdated": True
            }]
        )

    api = DepLensAPI(
        "http://testserver",
        transport=httpx.MockTransport(handler)
    )

    dependencies = api.get_dependencies(3,outdated_only=True)

    assert len(dependencies) == 1
    assert dependencies[0]["is_outdated"] is True

def test_get_findings_with_filters():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/scans/1/findings"

        params = request.url.params

        assert params["risk_tier"] == "HIGH"
        assert float(params["min_risk_score"]) == 0
        assert params["is_kev"] == "false"
        assert params["package_name"] == "urllib3"
        assert params["sort_by"] == "risk_score"
        assert params["sort_order"] == "desc"
        assert params["limit"] == "10"
        assert params["offset"] == "10"

        return httpx.Response(
            200,
            json={
                "total": 13,
                "limit": 10,
                "offset": 10,
                "items": [],
            },
        )

    api = DepLensAPI(
        transport=httpx.MockTransport(handler)
    )

    result = api.get_findings(
        1,
        risk_tier="HIGH",
        min_risk_score=0,
        is_kev=False,
        package_name="urllib3",
        limit=10,
        offset=10,
    )

    assert result["total"] == 13
    assert result["offset"] == 10


def test_get_findings_without_optional_filters():
    def handler(request):
        params = request.url.params

        assert "risk_tier" not in params
        assert "min_risk_score" not in params
        assert "is_kev" not in params
        assert "package_name" not in params

        assert params["limit"] == "50"
        assert params["offset"] == "0"

        return httpx.Response(
            200,
            json={
                "total": 0,
                "limit": 50,
                "offset": 0,
                "items": [],
            },
        )

    api = DepLensAPI(
        transport=httpx.MockTransport(handler)
    )

    result = api.get_findings(1)

    assert result["items"] == []
    assert result["total"] == 0

def test_get_project_trends():
    def handler(request):
        assert request.method == "GET"
        assert request.url.path == "/projects/1/trends"
        assert request.url.params["limit"] == "10"

        return httpx.Response(
            200,
            json=[
                {
                    "scan_id": 1,
                    "scanned_at": "2026-12-28T12:00:00Z",
                    "dependency_count": 2,
                    "outdated_count": 2,
                    "finding_count": 13,
                    "high_risk_count": 3,
                    "kev_count": 0,
                    "average_risk_score": 48.5,
                }
            ],
        )

    api = DepLensAPI(transport=httpx.MockTransport(handler))

    result = api.get_project_trends(project_id=1,limit=10,)

    assert len(result) == 1
    assert result[0]["finding_count"] == 13

def test_get_project_trends_empty():
    def handler(request):
        assert request.url.path == "/projects/2/trends"
        assert request.url.params["limit"] == "30"

        return httpx.Response(200, json=[])

    api = DepLensAPI(transport=httpx.MockTransport(handler))

    assert api.get_project_trends(2) == []