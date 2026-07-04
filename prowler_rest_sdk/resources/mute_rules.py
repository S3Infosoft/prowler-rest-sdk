"""Mute rule management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class MuteRulesResource(BaseResource):
    resource_type = "mute-rules"
    path = "/api/v1/mute-rules"
