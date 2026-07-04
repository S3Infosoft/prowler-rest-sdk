"""JSON:API helpers for the Prowler REST API."""

from __future__ import annotations

from typing import Any


def build_resource(
    resource_type: str,
    attributes: dict[str, Any] | None = None,
    *,
    resource_id: str | None = None,
    relationships: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON:API resource object for request bodies."""
    resource: dict[str, Any] = {"type": resource_type}
    if resource_id is not None:
        resource["id"] = resource_id
    if attributes:
        resource["attributes"] = attributes
    if relationships:
        resource["relationships"] = relationships
    return resource


def build_request_body(
    resource_type: str,
    attributes: dict[str, Any] | None = None,
    *,
    resource_id: str | None = None,
    relationships: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a JSON:API request document."""
    return {
        "data": build_resource(
            resource_type,
            attributes,
            resource_id=resource_id,
            relationships=relationships,
        )
    }


def build_relationship(resource_type: str, resource_id: str) -> dict[str, Any]:
    """Build a JSON:API to-one relationship payload."""
    return {"data": {"type": resource_type, "id": resource_id}}


def extract_attributes(document: dict[str, Any]) -> dict[str, Any]:
    """Extract attributes from a JSON:API single-resource response."""
    data = document.get("data")
    if not data:
        return {}
    if isinstance(data, list):
        return [
            item.get("attributes", {}) | {"id": item.get("id"), "type": item.get("type")}
            for item in data
        ]
    attrs = dict(data.get("attributes") or {})
    if data.get("id") is not None:
        attrs["id"] = data["id"]
    if data.get("type") is not None:
        attrs["type"] = data["type"]
    return attrs


def normalize_resource(resource: dict[str, Any]) -> dict[str, Any]:
    """Flatten a JSON:API resource into a single dict."""
    attrs = dict(resource.get("attributes") or {})
    if resource.get("id") is not None:
        attrs["id"] = resource["id"]
    if resource.get("type") is not None:
        attrs["type"] = resource["type"]
    return attrs
