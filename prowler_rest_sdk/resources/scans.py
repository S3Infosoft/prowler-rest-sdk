"""Scan management endpoints."""

from __future__ import annotations

from typing import Any

from prowler_rest_sdk._jsonapi import build_relationship, build_request_body
from prowler_rest_sdk.resources._base import BaseResource


class ScansResource(BaseResource):
    resource_type = "scans"
    path = "/api/v1/scans"

    def trigger(
        self,
        provider_id: str,
        *,
        name: str | None = None,
        scanner_args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Trigger a manual scan for a provider."""
        attributes: dict[str, Any] = {}
        if name:
            attributes["name"] = name
        if scanner_args:
            attributes["scanner_args"] = scanner_args

        relationships = {
            "provider": build_relationship("providers", provider_id),
        }
        body = build_request_body(
            self.resource_type,
            attributes or None,
            relationships=relationships,
        )
        return self._client._http.post(self.path, json=body)

    def get_compliance_report(self, scan_id: str, framework_name: str) -> bytes:
        """Download a compliance report as CSV."""
        result = self._client._http.get(
            f"{self.path}/{scan_id}/compliance/{framework_name}",
            accept="text/csv",
        )
        return result if isinstance(result, bytes) else str(result).encode()

    def get_report(self, scan_id: str) -> bytes:
        """Download a scan report."""
        result = self._client._http.get(
            f"{self.path}/{scan_id}/report",
            accept="application/octet-stream",
        )
        return result if isinstance(result, bytes) else str(result).encode()

    def get_threatscore(self, scan_id: str) -> dict[str, Any]:
        """Retrieve ThreatScore data for a scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/threatscore")

    def get_csa_report(self, scan_id: str) -> dict[str, Any]:
        """Retrieve CSA report for a scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/csa")

    def get_ens_report(self, scan_id: str) -> dict[str, Any]:
        """Retrieve ENS report for a scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/ens")

    def get_nis2_report(self, scan_id: str) -> dict[str, Any]:
        """Retrieve NIS2 report for a scan."""
        return self._client._http.get(f"{self.path}/{scan_id}/nis2")
