"""Cloud resource inventory endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class CloudResourcesResource(BaseResource):
    resource_type = "resources"
    path = "/api/v1/resources"

    def list_latest(
        self,
        *,
        filters: dict[str, Any] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List latest cloud resources."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            page_number=page_number,
            page_size=page_size,
            extra=extra_params or None,
        )
        return self._client._http.get(f"{self.path}/latest", params=params)

    def metadata(
        self,
        *,
        filters: dict[str, Any] | None = None,
        latest: bool = False,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """Retrieve resource metadata."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            extra=extra_params or None,
        )
        suffix = "/metadata/latest" if latest else "/metadata"
        return self._client._http.get(f"{self.path}{suffix}", params=params)

    def list_events(self, resource_id: str) -> dict[str, Any]:
        """List events for a cloud resource."""
        return self._client._http.get(f"{self.path}/{resource_id}/events")
