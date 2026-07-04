"""HTTP transport layer for the Prowler REST API."""

from __future__ import annotations

from typing import Any

import httpx

from prowler_rest_sdk.exceptions import (
    ProwlerAPIError,
    ProwlerAuthenticationError,
    ProwlerNotFoundError,
    ProwlerValidationError,
)

JSONAPI_CONTENT_TYPE = "application/vnd.api+json"
DEFAULT_BASE_URL = "https://api.prowler.com"
DEFAULT_TIMEOUT = 60.0


class HTTPClient:
    """Low-level HTTP client for Prowler API requests."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        api_key: str | None = None,
        access_token: str | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        httpx_client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.access_token = access_token
        self.timeout = timeout
        self._owns_client = httpx_client is None
        self._client = httpx_client or httpx.Client(timeout=timeout)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> HTTPClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def set_access_token(self, access_token: str | None) -> None:
        self.access_token = access_token

    def _auth_headers(self) -> dict[str, str]:
        if self.access_token:
            return {"Authorization": f"Bearer {self.access_token}"}
        if self.api_key:
            return {"Authorization": f"Api-Key {self.api_key}"}
        return {}

    def _headers(self, *, accept: str = JSONAPI_CONTENT_TYPE) -> dict[str, str]:
        headers = {
            "Accept": accept,
            "Content-Type": JSONAPI_CONTENT_TYPE,
        }
        headers.update(self._auth_headers())
        return headers

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        accept: str = JSONAPI_CONTENT_TYPE,
    ) -> httpx.Response:
        url = f"{self.base_url}{path}"
        response = self._client.request(
            method,
            url,
            params=params,
            json=json,
            headers=self._headers(accept=accept),
        )
        self._raise_for_status(response)
        return response

    def get(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        accept: str = JSONAPI_CONTENT_TYPE,
    ) -> dict[str, Any] | bytes | str:
        response = self.request("GET", path, params=params, accept=accept)
        if accept != JSONAPI_CONTENT_TYPE:
            return response.content
        if not response.content:
            return {}
        return response.json()

    def post(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        accept: str = JSONAPI_CONTENT_TYPE,
    ) -> dict[str, Any]:
        response = self.request("POST", path, params=params, json=json, accept=accept)
        if not response.content:
            return {}
        return response.json()

    def patch(
        self,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self.request("PATCH", path, params=params, json=json)
        if not response.content:
            return {}
        return response.json()

    def delete(self, path: str, *, params: dict[str, Any] | None = None) -> None:
        self.request("DELETE", path, params=params)

    @staticmethod
    def _raise_for_status(response: httpx.Response) -> None:
        if response.is_success:
            return

        body: dict[str, Any] = {}
        errors: list[dict[str, Any]] = []
        try:
            body = response.json()
            errors = body.get("errors") or []
        except Exception:
            body = {"detail": response.text}

        message = _format_error_message(response.status_code, errors, body)
        kwargs = {
            "status_code": response.status_code,
            "errors": errors,
            "response_body": body,
        }

        if response.status_code in (401, 403):
            raise ProwlerAuthenticationError(message, **kwargs)
        if response.status_code == 404:
            raise ProwlerNotFoundError(message, **kwargs)
        if response.status_code in (400, 422):
            raise ProwlerValidationError(message, **kwargs)
        raise ProwlerAPIError(message, **kwargs)


def _format_error_message(
    status_code: int,
    errors: list[dict[str, Any]],
    body: dict[str, Any],
) -> str:
    if errors:
        parts = []
        for err in errors:
            detail = err.get("detail") or err.get("title") or str(err)
            parts.append(detail)
        return f"HTTP {status_code}: {'; '.join(parts)}"
    detail = body.get("detail")
    if detail:
        return f"HTTP {status_code}: {detail}"
    return f"HTTP {status_code}: request failed"
