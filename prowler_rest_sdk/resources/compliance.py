"""Compliance overview endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class ComplianceOverviewsResource(BaseResource):
    resource_type = "compliance-overviews"
    path = "/api/v1/compliance-overviews"

    def attributes(self, **extra_params: Any) -> dict[str, Any]:
        """Retrieve compliance overview attributes."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get(f"{self.path}/attributes", params=params)

    def metadata(self, **extra_params: Any) -> dict[str, Any]:
        """Retrieve compliance overview metadata."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get(f"{self.path}/metadata", params=params)

    def requirements(
        self,
        *,
        filters: dict[str, Any] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List compliance requirements."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            page_number=page_number,
            page_size=page_size,
            extra=extra_params or None,
        )
        return self._client._http.get(f"{self.path}/requirements", params=params)
