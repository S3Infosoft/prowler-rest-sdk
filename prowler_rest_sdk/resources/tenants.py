"""Tenant management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class TenantsResource(BaseResource):
    resource_type = "tenants"
    path = "/api/v1/tenants"

    def list_memberships(self, tenant_id: str) -> dict[str, object]:
        """List memberships for a tenant."""
        return self._client._http.get(f"{self.path}/{tenant_id}/memberships")

    def list_invitations(
        self,
        *,
        filters: dict[str, object] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
    ) -> dict[str, object]:
        """List tenant invitations."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            page_number=page_number,
            page_size=page_size,
        )
        return self._client._http.get(f"{self.path}/invitations", params=params)

    def accept_invitation(self, token: str) -> dict[str, object]:
        """Accept a tenant invitation."""
        from prowler_rest_sdk._jsonapi import build_request_body

        body = build_request_body("invitation-accept", {"token": token})
        return self._client._http.post("/api/v1/invitations/accept", json=body)
