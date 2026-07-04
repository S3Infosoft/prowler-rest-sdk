"""Cloud provider management endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class ProvidersResource(BaseResource):
    resource_type = "providers"
    path = "/api/v1/providers"

    def test_connection(self, provider_id: str) -> dict[str, Any]:
        """Test connectivity for a provider."""
        return self._client._http.post(f"{self.path}/{provider_id}/connection")

    def list_secrets(
        self,
        *,
        filters: dict[str, Any] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
    ) -> dict[str, Any]:
        """List provider secrets."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            page_number=page_number,
            page_size=page_size,
        )
        return self._client._http.get(f"{self.path}/secrets", params=params)

    def get_secret(self, secret_id: str) -> dict[str, Any]:
        """Retrieve a provider secret."""
        return self._client._http.get(f"{self.path}/secrets/{secret_id}")

    def create_secret(self, attributes: dict[str, Any]) -> dict[str, Any]:
        """Create a provider secret."""
        from prowler_rest_sdk._jsonapi import build_request_body

        body = build_request_body("provider-secrets", attributes)
        return self._client._http.post(f"{self.path}/secrets", json=body)

    def update_secret(self, secret_id: str, attributes: dict[str, Any]) -> dict[str, Any]:
        """Update a provider secret."""
        from prowler_rest_sdk._jsonapi import build_request_body

        body = build_request_body("provider-secrets", attributes, resource_id=secret_id)
        return self._client._http.patch(f"{self.path}/secrets/{secret_id}", json=body)

    def delete_secret(self, secret_id: str) -> None:
        """Delete a provider secret."""
        self._client._http.delete(f"{self.path}/secrets/{secret_id}")
