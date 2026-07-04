"""Base resource class for Prowler API endpoints."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from prowler_rest_sdk._jsonapi import build_request_body
from prowler_rest_sdk._pagination import build_query_params, iter_items, iter_pages


class BaseResource:
    """Common CRUD operations for a JSON:API resource."""

    resource_type: str
    path: str

    def __init__(self, client: Any) -> None:
        self._client = client

    def list(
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
        """List resources with optional filtering and pagination."""
        params = build_query_params(
            filters=filters,
            fields=fields,
            include=include,
            sort=sort,
            page_number=page_number,
            page_size=page_size,
            extra=extra_params or None,
        )
        return self._client._http.get(self.path, params=params)

    def list_all(
        self,
        *,
        filters: dict[str, Any] | None = None,
        fields: dict[str, list[str]] | None = None,
        include: list[str] | None = None,
        sort: list[str] | None = None,
        page_size: int = 100,
        max_pages: int | None = None,
        **extra_params: Any,
    ) -> Iterator[dict[str, Any]]:
        """Iterate all resources, automatically paginating."""

        def fetch_page(page_number: int, page_size: int) -> dict[str, Any]:
            return self.list(
                filters=filters,
                fields=fields,
                include=include,
                sort=sort,
                page_number=page_number,
                page_size=page_size,
                **extra_params,
            )

        yield from iter_items(fetch_page, page_size=page_size, max_pages=max_pages)

    def iter_pages(
        self,
        *,
        filters: dict[str, Any] | None = None,
        fields: dict[str, list[str]] | None = None,
        include: list[str] | None = None,
        sort: list[str] | None = None,
        page_size: int = 100,
        max_pages: int | None = None,
        **extra_params: Any,
    ) -> Iterator[dict[str, Any]]:
        """Iterate raw paginated responses."""

        def fetch_page(page_number: int, page_size: int) -> dict[str, Any]:
            return self.list(
                filters=filters,
                fields=fields,
                include=include,
                sort=sort,
                page_number=page_number,
                page_size=page_size,
                **extra_params,
            )

        yield from iter_pages(fetch_page, page_size=page_size, max_pages=max_pages)

    def get(
        self,
        resource_id: str,
        *,
        fields: dict[str, list[str]] | None = None,
        include: list[str] | None = None,
        **extra_params: Any,
    ) -> dict[str, Any]:
        """Retrieve a single resource by ID."""
        params = build_query_params(
            fields=fields,
            include=include,
            extra=extra_params or None,
        )
        return self._client._http.get(f"{self.path}/{resource_id}", params=params)

    def create(
        self,
        attributes: dict[str, Any] | None = None,
        *,
        relationships: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Create a new resource."""
        body = build_request_body(
            self.resource_type,
            attributes,
            relationships=relationships,
        )
        return self._client._http.post(self.path, json=body)

    def update(
        self,
        resource_id: str,
        attributes: dict[str, Any] | None = None,
        *,
        relationships: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Partially update a resource."""
        body = build_request_body(
            self.resource_type,
            attributes,
            resource_id=resource_id,
            relationships=relationships,
        )
        return self._client._http.patch(f"{self.path}/{resource_id}", json=body)

    def delete(self, resource_id: str) -> None:
        """Delete a resource."""
        self._client._http.delete(f"{self.path}/{resource_id}")
