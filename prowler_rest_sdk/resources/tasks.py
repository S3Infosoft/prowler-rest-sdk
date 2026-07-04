"""Task management endpoints."""

from prowler_rest_sdk.resources._base import BaseResource


class TasksResource(BaseResource):
    resource_type = "tasks"
    path = "/api/v1/tasks"
