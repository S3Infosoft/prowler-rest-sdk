"""Token authentication endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk._jsonapi import build_request_body
from prowler_rest_sdk.resources._base import BaseResource


class TokensResource(BaseResource):
    resource_type = "tokens"
    path = "/api/v1/tokens"

    def obtain(
        self,
        email: str,
        password: str,
        *,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Obtain JWT access and refresh tokens using email and password."""
        attributes: dict[str, Any] = {"email": email, "password": password}
        if tenant_id:
            attributes["tenant_id"] = tenant_id
        body = build_request_body(self.resource_type, attributes)
        return self._client._http.post(self.path, json=body)

    def refresh(self, refresh_token: str) -> dict[str, Any]:
        """Refresh an access token using a refresh token."""
        body = build_request_body(
            "tokens-refresh",
            {"refresh": refresh_token},
        )
        return self._client._http.post("/api/v1/tokens/refresh", json=body)

    def switch_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Switch the active tenant for the current session."""
        body = build_request_body(
            "tokens-switch-tenant",
            {"tenant_id": tenant_id},
        )
        return self._client._http.post("/api/v1/tokens/switch", json=body)
