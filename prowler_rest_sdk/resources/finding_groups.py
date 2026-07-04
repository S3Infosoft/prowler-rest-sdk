"""Finding group endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class FindingGroupsResource(BaseResource):
    resource_type = "finding-groups"
    path = "/api/v1/finding-groups"

    def list_latest(
        self,
        *,
        filters: dict[str, Any] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List latest finding groups."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            page_number=page_number,
            page_size=page_size,
            extra=extra_params or None,
        )
        return self._client._http.get(f"{self.path}/latest", params=params)

    def list_resources(self, group_id: str, **extra_params: Any) -> dict[str, Any]:
        """List resources for a finding group."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get(
            f"{self.path}/{group_id}/resources",
            params=params,
        )

    def list_latest_resources(
        self,
        check_id: str,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List resources for a latest finding group by check ID."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get(
            f"{self.path}/latest/{check_id}/resources",
            params=params,
        )
