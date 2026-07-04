"""Attack paths scan endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk.resources._base import BaseResource


class AttackPathsScansResource(BaseResource):
    resource_type = "attack-paths-scans"
    path = "/api/v1/attack-paths-scans"

    def get_schema(self, scan_id: str) -> dict[str, Any]:
        """Retrieve the graph schema for an attack paths scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/schema")

    def list_queries(self, scan_id: str) -> dict[str, Any]:
        """List predefined queries for an attack paths scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/queries")

    def run_query(
        self,
        scan_id: str,
        *,
        query_id: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        """Run a predefined or custom query against an attack paths scan."""
        from prowler_rest_sdk._jsonapi import build_request_body

        attributes: dict[str, Any] = {}
        if query_id:
            attributes["query_id"] = query_id
        if query:
            attributes["query"] = query

        body = build_request_body("attack-paths-query", attributes or None)
        path = (
            f"{self.path}/{scan_id}/queries/run"
            if query_id
            else f"{self.path}/{scan_id}/queries/custom"
        )
        return self._client._http.post(path, json=body)
