"""Prowler API resource modules."""

from prowler_rest_sdk.resources.api_keys import ApiKeysResource
from prowler_rest_sdk.resources.attack_paths import AttackPathsScansResource
from prowler_rest_sdk.resources.compliance import ComplianceOverviewsResource
from prowler_rest_sdk.resources.finding_groups import FindingGroupsResource
from prowler_rest_sdk.resources.findings import FindingsResource
from prowler_rest_sdk.resources.integrations import IntegrationsResource
from prowler_rest_sdk.resources.mute_rules import MuteRulesResource
from prowler_rest_sdk.resources.overviews import OverviewsResource
from prowler_rest_sdk.resources.processors import ProcessorsResource
from prowler_rest_sdk.resources.provider_groups import ProviderGroupsResource
from prowler_rest_sdk.resources.providers import ProvidersResource
from prowler_rest_sdk.resources.resources import CloudResourcesResource
from prowler_rest_sdk.resources.roles import RolesResource
from prowler_rest_sdk.resources.scans import ScansResource
from prowler_rest_sdk.resources.schedules import SchedulesResource
from prowler_rest_sdk.resources.tasks import TasksResource
from prowler_rest_sdk.resources.tenants import TenantsResource
from prowler_rest_sdk.resources.tokens import TokensResource
from prowler_rest_sdk.resources.users import UsersResource

__all__ = [
    "ApiKeysResource",
    "AttackPathsScansResource",
    "ComplianceOverviewsResource",
    "FindingGroupsResource",
    "FindingsResource",
    "IntegrationsResource",
    "MuteRulesResource",
    "OverviewsResource",
    "ProcessorsResource",
    "ProviderGroupsResource",
    "ProvidersResource",
    "CloudResourcesResource",
    "RolesResource",
    "ScansResource",
    "SchedulesResource",
    "TasksResource",
    "TenantsResource",
    "TokensResource",
    "UsersResource",
]
