"""Shared IVCS discovery with binding-selected list and profile sources."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
from typing import Any, Mapping, Protocol, TYPE_CHECKING
from urllib.parse import quote

from ..models import GatewayAccountContext, VehicleDiscoveryContext, Vehicle, VehicleProfile, vehicle_merge_items, vehicle_resource_manifest
from .client import VehicleGatewayApiError, VehicleGatewayClient
from .contracts import VehicleOperation
from .bindings import DiscoverySource, IvcsBinding
from ..routing import vehicle_authorization

if TYPE_CHECKING:
    from ..models import VehicleGatewaySession


class GatewayDiscoveryRuntime(Protocol):
    """Provider-owned management discovery hooks used by common IVCS code."""

    def fetch_management_list(self, account: GatewayAccountContext, session: "VehicleGatewaySession") -> Any:
        ...

    def fetch_management_query(
        self,
        vehicle_id: str,
        account: GatewayAccountContext,
        session: "VehicleGatewaySession",
    ) -> Any:
        ...

_LOGGER = logging.getLogger(__name__)


@dataclass(frozen=True)
class ProfileFetchResult:
    """Normalized profiles and one raw response collection for persistence."""

    profiles: dict[str, dict[str, Any]]
    raw_response: Any
    resource_manifests: dict[str, dict[str, str | None]] = field(default_factory=dict)
    management_query_responses: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class VehicleListResult:
    """Vehicle list items and the raw response used to obtain them."""

    items: list[dict[str, Any]]
    raw_response: Any


def fetch_vehicle_list(
    binding: IvcsBinding,
    discovery_runtime: GatewayDiscoveryRuntime,
    gateway_client: VehicleGatewayClient,
    account: GatewayAccountContext,
    session: "VehicleGatewaySession",
) -> VehicleListResult:
    """Fetch a vehicle list using the binding's declared discovery source."""
    source = binding.discovery_plan.vehicle_list_source
    if source is DiscoverySource.OMP_MANAGEMENT_LIST:
        response = discovery_runtime.fetch_management_list(account, session)
        return VehicleListResult(vehicle_merge_items(response), response)
    if source is not DiscoverySource.IVCS_VCAM:
        raise ValueError(f"unsupported vehicle-list source for {binding.binding_id}")
    context = _gateway_discovery_context(binding, account, session, VehicleOperation.VEHICLE_LIST)
    response = gateway_client.request(context)
    items = response if isinstance(response, list) else response.get("data", []) if isinstance(response, Mapping) else []
    return VehicleListResult(
        [item for item in items if isinstance(item, dict)] if isinstance(items, list) else [],
        response,
    )


def fetch_profiles(
    binding: IvcsBinding,
    discovery_runtime: GatewayDiscoveryRuntime,
    gateway_client: VehicleGatewayClient,
    account: GatewayAccountContext,
    session: "VehicleGatewaySession",
    vehicle_items: list[dict[str, Any]],
    *,
    list_response: Any | None = None,
) -> ProfileFetchResult:
    """Read profiles using the binding's declared discovery source."""
    source = binding.discovery_plan.vehicle_profile_source
    if source is DiscoverySource.OMP_MANAGEMENT_LIST:
        return _fetch_omp_management_profiles(discovery_runtime, account, session, list_response)
    if source is DiscoverySource.IVCS_VEHICLE_INFO:
        return _fetch_gateway_profiles(binding, discovery_runtime, gateway_client, account, session, vehicle_items)
    raise ValueError(f"unsupported vehicle-profile source for {binding.binding_id}")


def _fetch_omp_management_profiles(
    discovery_runtime: GatewayDiscoveryRuntime,
    account: GatewayAccountContext,
    session: "VehicleGatewaySession",
    list_response: Any | None = None,
) -> ProfileFetchResult:
    response = list_response
    if response is None:
        response = discovery_runtime.fetch_management_list(account, session)
    profiles: dict[str, dict[str, Any]] = {}
    resource_manifests: dict[str, dict[str, str | None]] = {}
    for item in vehicle_merge_items(response):
        vehicle = Vehicle.from_api(item)
        if vehicle.id:
            profiles[vehicle.id] = vehicle.profile.as_storage()
            if manifest := vehicle_resource_manifest(item):
                resource_manifests[vehicle.id] = manifest
    return ProfileFetchResult(profiles, response, resource_manifests)


def _fetch_gateway_profiles(
    binding: IvcsBinding,
    discovery_runtime: GatewayDiscoveryRuntime,
    client: VehicleGatewayClient,
    account: GatewayAccountContext,
    session: "VehicleGatewaySession",
    vehicle_items: list[dict[str, Any]],
) -> ProfileFetchResult:
    profiles: dict[str, dict[str, Any]] = {}
    responses: dict[str, Any] = {}
    resource_manifests: dict[str, dict[str, str | None]] = {}
    management_query_responses: dict[str, Any] = {}
    for item in vehicle_items:
        vehicle_id = str(item.get("vehicleIdStr") or item.get("vehicleId") or "")
        if not vehicle_id:
            continue
        try:
            context = _gateway_discovery_context(binding, account, session, VehicleOperation.VEHICLE_PROFILE)
            response = client.request(context, path_values={"vehicle_id": quote(vehicle_id, safe="")})
        except VehicleGatewayApiError as error:
            _LOGGER.warning(
                "Huawei Auto Cloud vehicle profile request failed: "
                "binding=%s contract=%s method=%s path=%s status=%s code=%s msg=%s",
                binding.binding_id,
                error.contract_id,
                error.method,
                error.path_template,
                error.status,
                error.response.get("code") if isinstance(error.response, Mapping) else None,
                error.response.get("msg") if isinstance(error.response, Mapping) else None,
            )
        else:
            responses[vehicle_id] = response
            if manifest := vehicle_resource_manifest(response):
                resource_manifests[vehicle_id] = manifest
            profile = _profile_from_gateway_response(response, session.enterprise_code)
            if profile is not None:
                profiles[vehicle_id] = profile

        management_query = getattr(discovery_runtime, "fetch_management_query", None)
        if not callable(management_query):
            continue
        try:
            response = management_query(vehicle_id, account, session)
        except Exception as error:
            response = getattr(error, "response", None)
            _LOGGER.warning(
                "IVCS provider management vehicle query failed: "
                "binding=%s status=%s code=%s msg=%s error=%s",
                binding.binding_id,
                getattr(error, "status", None),
                response.get("code") if isinstance(response, Mapping) else None,
                response.get("msg") if isinstance(response, Mapping) else None,
                type(error).__name__,
            )
        else:
            management_query_responses[vehicle_id] = response
            if manifest := vehicle_resource_manifest(response):
                resource_manifests[vehicle_id] = manifest
    return ProfileFetchResult(profiles, responses, resource_manifests, management_query_responses)


def _gateway_discovery_context(
    binding: IvcsBinding,
    account: GatewayAccountContext,
    session: "VehicleGatewaySession",
    operation: VehicleOperation,
) -> VehicleDiscoveryContext:
    return VehicleDiscoveryContext(
        binding_id=binding.binding_id,
        enterprise_code=binding.enterprise_code,
        gateway_origin=binding.gateway_origin,
        authorization=vehicle_authorization(session),
        ivcs_device_id=account.ivcs_device_id,
        account_generation=account.account_generation,
        session_id=session.session_id,
        session_generation=session.generation,
        contract=binding.contract(operation),
        header_profile=binding.header_profile,
    )


def _profile_from_gateway_response(response: Any, enterprise_code: str) -> dict[str, Any] | None:
    """Project only documented profile fields and retain unknown payloads raw."""
    candidate = response
    while isinstance(candidate, Mapping):
        nested = next(
            (candidate.get(key) for key in ("data", "result", "vehicleInfo") if isinstance(candidate.get(key), Mapping)),
            None,
        )
        if nested is None:
            break
        candidate = nested
    if not isinstance(candidate, Mapping):
        return None
    profile = VehicleProfile.from_api(candidate).as_storage()
    if not any(profile.get(key) for key in ("modelCode", "modelName", "projectCode")):
        return None
    profile["enterpriseCode"] = profile.get("enterpriseCode") or enterprise_code
    return profile
