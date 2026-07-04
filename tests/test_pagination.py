"""Tests for query parameter builders."""

from prowler_rest_sdk._pagination import build_query_params


def test_build_query_params_filters():
    params = build_query_params(
        filters={"state": "completed", "provider_type": "aws"},
        page_number=2,
        page_size=50,
        sort=["-inserted_at"],
        include=["provider"],
    )
    assert params["filter[state]"] == "completed"
    assert params["filter[provider_type]"] == "aws"
    assert params["page[number]"] == 2
    assert params["page[size]"] == 50
    assert params["sort"] == "-inserted_at"
    assert params["include"] == "provider"


def test_build_query_params_list_filter():
    params = build_query_params(
        filters={"provider__in": ["id-1", "id-2"]},
    )
    assert params["filter[provider__in]"] == "id-1,id-2"
