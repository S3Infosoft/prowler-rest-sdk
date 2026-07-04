"""Provider group management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class ProviderGroupsResource(BaseResource):
    resource_type = "provider-groups"
    path = "/api/v1/provider-groups"

    def list_providers(self, group_id: str) -> dict[str, object]:
        """List providers in a provider group."""
        return self._client._http.get(
            f"{self.path}/{group_id}/relationships/providers",
        )
