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