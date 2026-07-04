"""Role management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class RolesResource(BaseResource):
    resource_type = "roles"
    path = "/api/v1/roles"

    def list_provider_groups(self, role_id: str) -> dict[str, object]:
        """List provider groups assigned to a role."""
        return self._client._http.get(
            f"{self.path}/{role_id}/relationships/provider_groups",
        )
