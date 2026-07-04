"""Finding management endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class FindingsResource(BaseResource):
    resource_type = "findings"
    path = "/api/v1/findings"

    def list_latest(
        self,
        *,
        filters: dict[str, Any] | None = None,
        fields: dict[str, list[str]] | None = None,
        include: list[str] | None = None,
        sort: list[str] | None = None,
        page_number: int | None = None,
        page_size: int | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List latest findings across scans."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            fields=fields,
            include=include,
            sort=sort,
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
        """Retrieve findings metadata."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            extra=extra_params or None,
        )
        suffix = "/metadata/latest" if latest else "/metadata"
        return self._client._http.get(f"{self.path}{suffix}", params=params)

    def services_regions(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """List services and regions with findings."""
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(
            filters=filters,
            extra=extra_params or None,
        )
        return self._client._http.get(
            f"{self.path}/findings_services_regions",
            params=params,
        )
