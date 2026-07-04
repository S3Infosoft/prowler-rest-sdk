"""Tests for the Prowler client."""

import httpx
import pytest

from prowler_rest_sdk import ProwlerClient
from prowler_rest_sdk.exceptions import ProwlerAuthenticationError, ProwlerNotFoundError


@pytest.fixture
def client(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/scans",
        match_params={"filter[state]": "completed"},
        json={
            "data": [
                {
                    "type": "scans",
                    "id": "scan-1",
                    "attributes": {"name": "daily-aws", "state": "completed"},
                }
            ],
            "meta": {"pagination": {"count": 1, "pages": 1}},
        },
    )
    return ProwlerClient(api_key="test-key")


def test_client_requires_auth():
    with pytest.raises(ValueError, match="api_key or access_token"):
        ProwlerClient()


def test_scans_list(client):
    response = client.scans.list(filters={"state": "completed"})
    assert len(response["data"]) == 1
    assert response["data"][0]["id"] == "scan-1"


def test_api_key_auth_header(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/users/me",
        json={"data": {"type": "users", "id": "u-1", "attributes": {"email": "a@b.c"}}},
    )
    client = ProwlerClient(api_key="pk_test_123")
    client.users.me()
    request = httpx_mock.get_requests()[0]
    assert request.headers["Authorization"] == "Api-Key pk_test_123"
    assert request.headers["Accept"] == "application/vnd.api+json"


def test_bearer_auth_header(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/users/me",
        json={"data": {"type": "users", "id": "u-1", "attributes": {}}},
    )
    client = ProwlerClient(access_token="jwt-token")
    client.users.me()
    request = httpx_mock.get_requests()[0]
    assert request.headers["Authorization"] == "Bearer jwt-token"


def test_from_credentials(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/tokens",
        method="POST",
        json={
            "data": {
                "type": "tokens",
                "attributes": {"access": "new-access", "refresh": "new-refresh"},
            }
        },
    )
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/users/me",
        json={"data": {"type": "users", "id": "u-1", "attributes": {}}},
    )

    client = ProwlerClient.from_credentials("user@example.com", "secret")
    client.users.me()
    token_request = httpx_mock.get_requests()[0]
    assert token_request.method == "POST"
    auth_request = httpx_mock.get_requests()[1]
    assert auth_request.headers["Authorization"] == "Bearer new-access"


def test_authentication_error(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/scans",
        status_code=401,
        json={"errors": [{"detail": "Invalid credentials"}]},
    )
    client = ProwlerClient(api_key="bad-key")
    with pytest.raises(ProwlerAuthenticationError):
        client.scans.list()


def test_not_found_error(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/scans/missing",
        status_code=404,
        json={"errors": [{"detail": "Not found"}]},
    )
    client = ProwlerClient(api_key="test-key")
    with pytest.raises(ProwlerNotFoundError):
        client.scans.get("missing")


def test_trigger_scan(httpx_mock):
    httpx_mock.add_response(
        url="https://api.prowler.com/api/v1/scans",
        method="POST",
        status_code=202,
        json={
            "data": {
                "type": "tasks",
                "id": "task-1",
                "attributes": {"state": "available", "name": "scan"},
            }
        },
    )
    client = ProwlerClient(api_key="test-key")
    response = client.scans.trigger("provider-uuid", name="manual-scan")
    request = httpx_mock.get_requests()[0]
    body = request.read()
    assert b"provider-uuid" in body
    assert response["data"]["id"] == "task-1"


def test_custom_base_url(httpx_mock):
    httpx_mock.add_response(
        url="http://localhost:8080/api/v1/providers",
        json={"data": []},
    )
    client = ProwlerClient(api_key="local-key", base_url="http://localhost:8080")
    client.providers.list()
    assert httpx_mock.get_requests()[0].url == "http://localhost:8080/api/v1/providers"
