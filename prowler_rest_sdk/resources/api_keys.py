"""API key management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class ApiKeysResource(BaseResource):
    resource_type = "api-keys"
    path = "/api/v1/api-keys"

    def revoke(self, api_key_id: str) -> None:
        """Revoke an API key."""
        self._client._http.delete(f"{self.path}/{api_key_id}/revoke")
