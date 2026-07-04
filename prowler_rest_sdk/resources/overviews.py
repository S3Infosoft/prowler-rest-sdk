"""Dashboard overview endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class OverviewsResource:
    """Aggregated dashboard summaries."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def findings(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/findings", params=params)

    def findings_severity(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/findings_severity", params=params)

    def findings_severity_timeseries(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get(
            "/api/v1/overviews/findings_severity/timeseries",
            params=params,
        )

    def providers(self, **extra_params: Any) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/providers", params=params)

    def providers_count(self, **extra_params: Any) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/providers/count", params=params)

    def services(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/services", params=params)

    def regions(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/regions", params=params)

    def categories(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/categories", params=params)

    def threatscore(self, **extra_params: Any) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/threatscore", params=params)

    def attack_surfaces(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/attack-surfaces", params=params)

    def compliance_watchlist(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get(
            "/api/v1/overviews/compliance-watchlist",
            params=params,
        )

    def resource_groups(
        self,
        *,
        filters: dict[str, Any] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        from prowler_rest_sdk._pagination import build_query_params

        params = build_query_params(filters=filters, extra=extra_params or None)
        return self._client._http.get("/api/v1/overviews/resource-groups", params=params)
