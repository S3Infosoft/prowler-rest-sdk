"""Query parameter builders for JSON:API filters and pagination."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any


def build_query_params(
    *,
    filters: dict[str, Any] | None = None,
    fields: dict[str, list[str]] | None = None,
    include: list[str] | None = None,
    sort: list[str] | None = None,
    page_number: int | None = None,
    page_size: int | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert SDK kwargs into Prowler API query parameters."""
    params: dict[str, Any] = {}

    if filters:
        for key, value in filters.items():
            if value is None:
                continue
            param_key = key if key.startswith("filter[") else f"filter[{key}]"
            if isinstance(value, list):
                params[param_key] = ",".join(str(v) for v in value)
            else:
                params[param_key] = value

    if fields:
        for resource_type, field_list in fields.items():
            params[f"fields[{resource_type}]"] = ",".join(field_list)

    if include:
        params["include"] = ",".join(include)

    if sort:
        params["sort"] = ",".join(sort)

    if page_number is not None:
        params["page[number]"] = page_number

    if page_size is not None:
        params["page[size]"] = page_size

    if extra:
        params.update(extra)

    return params


def iter_pages(
    fetch_page: Any,
    *,
    page_size: int = 100,
    max_pages: int | None = None,
) -> Iterator[dict[str, Any]]:
    """Iterate all pages from a paginated list endpoint."""
    page_number = 1
    pages_fetched = 0

    while True:
        response = fetch_page(page_number=page_number, page_size=page_size)
        data = response.get("data") or []
        if not isinstance(data, list):
            yield response
            return

        yield response

        if not data:
            return

        meta = response.get("meta") or {}
        pagination = meta.get("pagination") or {}
        total_pages = pagination.get("pages")
        if total_pages is not None and page_number >= total_pages:
            return

        links = response.get("links") or {}
        if not links.get("next"):
            if len(data) < page_size:
                return

        page_number += 1
        pages_fetched += 1
        if max_pages is not None and pages_fetched >= max_pages:
            return


def iter_items(
    fetch_page: Any,
    *,
    page_size: int = 100,
    max_pages: int | None = None,
) -> Iterator[dict[str, Any]]:
    """Iterate individual resources across all pages."""
    for page in iter_pages(fetch_page, page_size=page_size, max_pages=max_pages):
        data = page.get("data") or []
        if isinstance(data, list):
            yield from data
        else:
            yield data
