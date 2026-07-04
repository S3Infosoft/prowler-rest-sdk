"""Integration management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class IntegrationsResource(BaseResource):
    resource_type = "integrations"
    path = "/api/v1/integrations"

    def test_connection(self, integration_id: str) -> dict[str, object]:
        """Test connectivity for an integration."""
        return self._client._http.post(f"{self.path}/{integration_id}/connection")

    def list_jira_dispatches(self, integration_id: str) -> dict[str, object]:
        """List JIRA dispatches for an integration."""
        return self._client._http.get(
            f"{self.path}/{integration_id}/jira/dispatches",
        )
