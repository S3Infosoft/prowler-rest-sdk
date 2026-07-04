"""Tests for JSON:API helpers."""

from prowler_rest_sdk._jsonapi import (
    build_relationship,
    build_request_body,
    normalize_resource,
)


def test_build_request_body():
    body = build_request_body("scans", {"name": "test-scan"})
    assert body == {
        "data": {
            "type": "scans",
            "attributes": {"name": "test-scan"},
        }
    }


def test_build_relationship():
    rel = build_relationship("providers", "abc-123")
    assert rel == {"data": {"type": "providers", "id": "abc-123"}}


def test_normalize_resource():
    resource = {
        "type": "findings",
        "id": "f-1",
        "attributes": {"severity": "critical", "status": "FAIL"},
    }
    assert normalize_resource(resource) == {
        "severity": "critical",
        "status": "FAIL",
        "id": "f-1",
        "type": "findings",
    }
