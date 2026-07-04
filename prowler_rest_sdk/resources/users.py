"""User management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class UsersResource(BaseResource):
    resource_type = "users"
    path = "/api/v1/users"

    def me(self) -> dict[str, object]:
        """Retrieve the authenticated user."""
        return self._client._http.get(f"{self.path}/me")

    def list_roles(self, user_id: str) -> dict[str, object]:
        """List roles assigned to a user."""
        return self._client._http.get(
            f"{self.path}/{user_id}/relationships/roles",
        )

    def list_memberships(self, user_id: str) -> dict[str, object]:
        """List tenant memberships for a user."""
        return self._client._http.get(f"{self.path}/{user_id}/memberships")
