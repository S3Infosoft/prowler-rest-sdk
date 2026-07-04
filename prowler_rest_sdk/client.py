"""Main Prowler REST API client."""

from __future__ import annotations

from typing import Any

import httpx

from prowler_rest_sdk._http import DEFAULT_BASE_URL, HTTPClient
from prowler_rest_sdk.resources import (
    ApiKeysResource,
    AttackPathsScansResource,
    ComplianceOverviewsResource,
    CloudResourcesResource,
    FindingGroupsResource,
    FindingsResource,
    IntegrationsResource,
    MuteRulesResource,
    OverviewsResource,
    ProcessorsResource,
    ProviderGroupsResource,
    ProvidersResource,
    RolesResource,
    ScansResource,
    SchedulesResource,
    TasksResource,
    TenantsResource,
    TokensResource,
    UsersResource,
)


class ProwlerClient:
    """
    Python client for the Prowler REST API (Prowler App / Prowler Cloud).

    Supports API key or JWT bearer authentication against Prowler Cloud
    (https://api.prowler.com) or a self-hosted Prowler App instance.

    Example:
        >>> client = ProwlerClient(api_key="your-api-key")
        >>> scans = client.scans.list(filters={"state": "completed"})
        >>> for finding in client.findings.list_all(filters={"severity": "critical"}):
        ...     print(finding["attributes"]["check_id"])
    """

    def __init__(
        self,
        *,
        api_key: str | None = None,
        access_token: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 60.0,
        httpx_client: httpx.Client | None = None,
        allow_unauthenticated: bool = False,
    ) -> None:
        if not allow_unauthenticated and not api_key and not access_token:
            raise ValueError("Either api_key or access_token is required")

        self._http = HTTPClient(
            base_url=base_url,
            api_key=api_key,
            access_token=access_token,
            timeout=timeout,
            httpx_client=httpx_client,
        )

        self.tokens = TokensResource(self)
        self.api_keys = ApiKeysResource(self)
        self.scans = ScansResource(self)
        self.findings = FindingsResource(self)
        self.finding_groups = FindingGroupsResource(self)
        self.providers = ProvidersResource(self)
        self.provider_groups = ProviderGroupsResource(self)
        self.cloud_resources = CloudResourcesResource(self)
        self.tasks = TasksResource(self)
        self.tenants = TenantsResource(self)
        self.users = UsersResource(self)
        self.roles = RolesResource(self)
        self.integrations = IntegrationsResource(self)
        self.compliance_overviews = ComplianceOverviewsResource(self)
        self.overviews = OverviewsResource(self)
        self.mute_rules = MuteRulesResource(self)
        self.processors = ProcessorsResource(self)
        self.schedules = SchedulesResource(self)
        self.attack_paths_scans = AttackPathsScansResource(self)

    @classmethod
    def from_credentials(
        cls,
        email: str,
        password: str,
        *,
        tenant_id: str | None = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 60.0,
    ) -> ProwlerClient:
        """
        Authenticate with email/password and return a client with a JWT access token.

        Creates a temporary unauthenticated client to obtain tokens, then returns
        a fully authenticated client.
        """
        bootstrap = cls(
            allow_unauthenticated=True,
            base_url=base_url,
            timeout=timeout,
        )
        try:
            response = bootstrap.tokens.obtain(
                email,
                password,
                tenant_id=tenant_id,
            )
            access_token = _extract_access_token(response)
            return cls(
                access_token=access_token,
                base_url=base_url,
                timeout=timeout,
            )
        finally:
            bootstrap.close()

    def set_access_token(self, access_token: str) -> None:
        """Update the JWT access token used for subsequent requests."""
        self._http.set_access_token(access_token)

    def refresh_token(self, refresh_token: str) -> dict[str, Any]:
        """Refresh the access token and update the client."""
        response = self.tokens.refresh(refresh_token)
        access_token = _extract_access_token(response)
        if access_token:
            self.set_access_token(access_token)
        return response

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> ProwlerClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _extract_access_token(response: dict[str, Any]) -> str:
    data = response.get("data") or {}
    attributes = data.get("attributes") or {}
    access_token = attributes.get("access")
    if not access_token:
        raise ValueError("Token response did not include an access token")
    return access_token
