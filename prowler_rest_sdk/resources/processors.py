"""Post-processor management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class ProcessorsResource(BaseResource):
    resource_type = "processors"
    path = "/api/v1/processors"
