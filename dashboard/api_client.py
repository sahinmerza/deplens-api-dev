import os
from typing import Any

import httpx

class APIError(Exception):
    def __init__(self,detail: Any,status_code: int | None = None):

        self.detail = detail
        self.status_code = status_code

        super().__init__(str(detail))

class DepLensAPI:
    def __init__(
        self,
        base_url: str | None = None,
        transport: httpx.BaseTransport | None = None
    ):

        self.base_url = (
            base_url
            or os.getenv("API_BASE_URL","http://127.0.0.1:8000")
        ).rstrip("/")

        self.transport = transport

    def request(
        self,
        method: str,
        path: str,
        *,
        timeout: float = 10.0,
        **kwargs
    ) -> Any:

        try:
            with httpx.Client(
                base_url=self.base_url,
                timeout=timeout,
                transport=self.transport
            ) as client:

                response = client.request(method,path,**kwargs)
        except httpx.TimeoutException as exc:
            raise APIError("The backend request timed out") from exc

        except httpx.RequestError as exc:
            raise APIError("Unable to connect to the DepLens backend") from exc

        if not response.is_success:
            try:
                payload = response.json()

                detail = (
                    payload.get("detail", "API request failed")
                    if isinstance(payload, dict)
                    else payload
                )
            except ValueError:
                detail = "API request failed"
            raise APIError(detail,response.status_code)

        try:
            return response.json()
        except ValueError as exc:
            raise APIError(
                "Invalid response from the backend",
                response.status_code
            ) from exc

    def get_readiness(self) -> dict:
        return self.request("GET","/health/ready")

    def get_projects(self) -> list[dict]:
        return self.request("GET","/projects")

    def create_project(
        self,
        name: str,
        description: str | None = None
    ) -> dict:

        return self.request(
            "POST",
            "/projects",
            json={"name": name,"description": description}
        )
    
    def get_project_scans(self,project_id: int) -> list[dict]:
        return self.request("GET",f"/projects/{project_id}/scans")

    def run_scan(
        self,
        project_id: int,
        filename: str,
        content: bytes
    ) -> dict:

        return self.request(
            "POST",
            f"/projects/{project_id}/scans",
            timeout=300.0,
            files={"file": (filename,content,"text/plain")}
        )