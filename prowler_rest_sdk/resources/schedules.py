"""Scan schedule endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class SchedulesResource(BaseResource):
    resource_type = "schedules"
    path = "/api/v1/schedules/daily"
