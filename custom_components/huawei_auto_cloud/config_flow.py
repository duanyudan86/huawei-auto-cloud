"""Config flow for a fresh Huawei Auto Cloud installation."""

from __future__ import annotations

from dataclasses import asdict, replace
import logging
import time
import uuid
from typing import Any

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.core import callback

from .const import CONF_ASSET_KEY, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_SECONDS, DISCOVERED_VEHICLE_SPEC_ID, DOMAIN, FIRMWARE_REFRESH_SECONDS, MIN_SCAN_INTERVAL_SECONDS, UNROUTABLE_BINDING_ID, UNROUTABLE_ENTERPRISE_CODE, UNROUTABLE_SESSION_ID, UNROUTABLE_VEHICLE_ID, scan_interval_seconds
from .models import Vehicle, VehicleProfile, VehicleRoute, firmware_sw_version, vehicle_resource_manifest
from .providers.base import ProviderApiError, ProviderAuthError, ProviderAuthorizationError
from .providers.registry import create_provider
from .gateway.contracts import VehicleOperation
from .gateway.bindings import DiscoverySource, binding_for_id
from .routing import RouteRegistry, RouteUnavailable
from .specs import vehicle_spec_for
from .account_asset_store import AccountAssetStore, IdentityStore, encrypt_password
from .gateway.client import VehicleGatewayApiError, VehicleGatewayClient

_LOGGER = logging.getLogger(__name__)


class HuaweiAutoCloudConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._phone: str | None = None
        self._password: str | None = None
        self._identity: dict[str, Any] | None = None
        self._identity_store: IdentityStore | None = None
        self._provider = create_provider("huawei_omp")
        self._reauth_entry: Any | None = None
        self._asset_revision: int = 0
        self._existing_asset: dict[str, Any] | None = None

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is not None:
            phone = str(user_input.get("phone", "")).strip()
            password = str(user_input.get("password", ""))
            if phone and password:
                self._phone, self._password = phone, password
                if self._reauth_entry is None:
                    self._identity_store = IdentityStore(self.hass)
                    self._identity = await self._identity_store.async_get_or_create(phone, "huawei_omp")
                    await self.async_set_unique_id(phone)
                    self._abort_if_unique_id_configured()
                try:
                    await self.hass.async_add_executor_job(self._request_sms)
                    return self.async_show_form(step_id="sms", data_schema=vol.Schema({vol.Required("sms_code"): str}), errors={})
                except ProviderAuthError:
                    errors["base"] = "invalid_auth"
                except Exception:
                    _LOGGER.exception("Huawei SMS request failed")
                    errors["base"] = "cannot_connect"
                self._clear_login_state(preserve_reauth=self._reauth_entry is not None)
            else:
                errors["base"] = "invalid_auth"
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({vol.Required("phone"): str, vol.Required("password"): str}),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]):
        """Reauthenticate an existing entry without creating another account asset."""
        entry_id = self.context.get("entry_id")
        get_entry = getattr(self.hass.config_entries, "async_get_entry", None)
        self._reauth_entry = get_entry(entry_id) if entry_id and get_entry else None
        asset_key = entry_data.get(CONF_ASSET_KEY)
        if self._reauth_entry is None or not isinstance(asset_key, str) or not asset_key:
            return self.async_abort(reason="reauth_failed")
        self._identity_store = IdentityStore(self.hass)
        self._identity = await self._identity_store.async_get_or_create(asset_key, "huawei_omp")
        store = AccountAssetStore(self.hass, asset_key, "huawei_omp")
        self._asset_revision, self._existing_asset = await store.async_load()
        if not self._existing_asset:
            return self.async_abort(reason="reauth_failed")
        return await self.async_step_user()

    async def async_step_sms(self, user_input: dict[str, Any] | None = None):
        if user_input is None:
            return self.async_show_form(step_id="sms", data_schema=vol.Schema({vol.Required("sms_code"): str}), errors={})
        sms_code = str(user_input.get("sms_code", "")).strip()
        if not sms_code:
            return self.async_show_form(step_id="sms", data_schema=vol.Schema({vol.Required("sms_code"): str}), errors={"base": "invalid_auth"})
        try:
            asset_key, payload = await self.hass.async_add_executor_job(self._login, sms_code)
            assert self._identity is not None
            store = AccountAssetStore(self.hass, asset_key, "huawei_omp")
            expected_revision = self._asset_revision if self._reauth_entry is not None else 0
            if not await store.async_save_if_revision(expected_revision, expected_revision + 1, payload):
                if self._reauth_entry is not None:
                    self._asset_revision, self._existing_asset = await store.async_load()
                raise RuntimeError("account asset changed during authentication; retry reauth")
            if self._reauth_entry is not None:
                if self._reauth_entry.data.get(CONF_ASSET_KEY) != asset_key:
                    raise ValueError("reauthentication attempted to replace the account asset")
                return self.async_update_reload_and_abort(
                    self._reauth_entry,
                    data_updates={CONF_ASSET_KEY: asset_key},
                    reason="reauth_successful",
                )
            return self.async_create_entry(
                title="Huawei Auto Cloud",
                data={CONF_ASSET_KEY: asset_key},
                options={CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL_SECONDS},
            )
        except ProviderAuthError:
            return self.async_show_form(step_id="user", data_schema=_login_schema(), errors={"base": "invalid_auth"})
        except ProviderApiError as error:
            _LOGGER.warning(
                "Huawei Auto Cloud OMP login request failed: status=%s response=%s redirect=%s",
                error.status,
                error.response,
                error.response_headers.get("Location"),
            )
            return self.async_show_form(step_id="user", data_schema=_login_schema(), errors={"base": "cannot_connect"})
        except (ValueError, RuntimeError):
            _LOGGER.exception("Huawei Auto Cloud login failed")
            return self.async_show_form(step_id="user", data_schema=_login_schema(), errors={"base": "cannot_connect"})
        except Exception:
            # A config flow must never let a storage or framework exception
            # escape as Home Assistant's opaque "Unknown error occurred" UI.
            # The traceback remains available locally for diagnosis.
            _LOGGER.exception("Huawei Auto Cloud login failed unexpectedly")
            return self.async_show_form(step_id="user", data_schema=_login_schema(), errors={"base": "cannot_connect"})
        finally:
            if self._identity_store is not None and self._identity is not None:
                try:
                    await self._identity_store.async_save(self._identity)
                except Exception:
                    # Do not let identity persistence hide the preceding login
                    # result or turn a user-visible flow into an unknown error.
                    _LOGGER.exception("Huawei Auto Cloud could not persist device identity")
            self._clear_login_state(preserve_reauth=self._reauth_entry is not None)

    def _request_sms(self) -> None:
        if not self._identity or not self._phone:
            raise RuntimeError("login state is incomplete")
        self._provider.request_sms(phone=self._phone, identity=self._identity)

    def _login(self, sms_code: str) -> tuple[str, dict[str, Any]]:
        if not self._identity or self._phone is None or self._password is None:
            raise RuntimeError("login state is incomplete")
        identity = self._identity
        prepared = self._provider.prepare_login(
            phone=self._phone,
            password=self._password,
            sms_code=sms_code,
            identity=identity,
        )
        login = prepared["login"]
        st_auth = prepared["st_auth"]
        service_token = prepared["service_token"]
        huawei_user_id = prepared["user_id"]
        huawei = prepared["auth_client"]
        provider = self._provider
        gateway_client = provider.gateway_client
        auth_code = huawei.silent_token(service_token)
        user_response = provider.user_auth(
            auth_code=auth_code,
            device_id=str(identity["omp_device_id"]),
            device_model=str(identity["device_model"]),
            native_device_model=str(identity["native_device_model"]),
        )
        if provider.session_key_status(user_response) == "1":
            untrusted = provider.credentials(user_response)
            untrusted_user = untrusted.get("user_info")
            untrusted_user_id = untrusted_user.get("userId") if isinstance(untrusted_user, dict) else None
            untrusted_xid = untrusted.get("xid")
            if isinstance(untrusted_user_id, str) and untrusted_user_id and isinstance(untrusted_xid, str) and untrusted_xid:
                provider.force_login(
                    xid=untrusted_xid,
                    device_id=str(identity["omp_device_id"]),
                    user_id=untrusted_user_id,
                    native_device_model=str(identity["native_device_model"]),
                )
                user_response = provider.user_auth(
                    auth_code=auth_code,
                    device_id=str(identity["omp_device_id"]),
                    device_model=str(identity["device_model"]),
                    native_device_model=str(identity["native_device_model"]),
                )
        credentials = provider.credentials(user_response)
        required = (credentials.get("access_token"), credentials.get("refresh_token"), credentials.get("xid"))
        if not all(isinstance(value, str) and value for value in required):
            _LOGGER.warning(
                "Huawei Auto Cloud OMP user_auth returned an incomplete session: "
                "shape=%s has_access_token=%s has_refresh_token=%s has_xid=%s",
                provider.safe_response_shape(user_response),
                isinstance(credentials.get("access_token"), str) and bool(credentials["access_token"]),
                isinstance(credentials.get("refresh_token"), str) and bool(credentials["refresh_token"]),
                isinstance(credentials.get("xid"), str) and bool(credentials["xid"]),
            )
            raise ValueError("OMP login did not return a complete account session")
        user_info = credentials.get("user_info")
        omp_user_id = user_info.get("userId") if isinstance(user_info, dict) else huawei_user_id
        account = provider.create_account_session(credentials, str(omp_user_id), identity)
        vehicle_auth_responses: dict[str, Any] = {}
        sessions_by_binding = {}
        has_unroutable_authorization = False
        for binding in provider.vehicle_authorization_bindings():
            enterprise_code = binding.omp_enterprise_code
            try:
                response = provider.vehicle_auth(account=account, enterprise_code=enterprise_code)
            except ProviderApiError as error:
                _LOGGER.debug(
                    "Huawei Auto Cloud OMP vehicle authorization failed: EC=%s status=%s",
                    enterprise_code or "<default>",
                    error.status,
                )
                continue
            vehicle_auth_responses[enterprise_code or "default"] = response
            has_unroutable_authorization |= provider.has_unroutable_vehicle_authorization(response)
            try:
                for session in provider.create_vehicle_gateway_sessions(response).values():
                    sessions_by_binding[session.binding_id] = session
            except ProviderAuthorizationError:
                continue
        sessions = {session.session_id: session for session in sessions_by_binding.values()}
        initial_sessions = sessions
        sessions, refresh_failures = provider.refresh_vehicle_gateway_sessions(account, initial_sessions)
        for session_id, error_name in refresh_failures.items():
            _LOGGER.warning(
                "Huawei Auto Cloud gateway binding refresh failed: binding=%s error=%s",
                initial_sessions[session_id].binding_id,
                error_name,
            )
        discovered: list[tuple[str, Vehicle, dict[str, str | None] | None]] = []
        raw_vehicle_lists: dict[str, Any] = {}
        raw_vehicle_profiles: dict[str, Any] = {}
        raw_vehicle_management_queries: dict[str, Any] = {}
        for session_id, session in sessions.items():
            try:
                binding = binding_for_id(session.binding_id)
                list_result = provider.fetch_vehicle_list(binding, account, session)
                vehicle_items = list_result.items
                profile_result = provider.fetch_profiles(
                    binding,
                    account,
                    session,
                    vehicle_items,
                    list_response=(
                        list_result.raw_response
                        if binding.discovery_plan.vehicle_list_source is DiscoverySource.OMP_MANAGEMENT_LIST
                        else None
                    ),
                )
            except VehicleGatewayApiError as error:
                _LOGGER.warning(
                    "Huawei Auto Cloud vehicle gateway discovery failed: "
                    "binding=%s contract=%s method=%s path=%s status=%s code=%s msg=%s",
                    session.binding_id,
                    error.contract_id,
                    error.method,
                    error.path_template,
                    error.status,
                    error.response.get("code") if isinstance(error.response, dict) else None,
                    error.response.get("msg") if isinstance(error.response, dict) else None,
                )
                continue
            except (ProviderApiError, ProviderAuthorizationError, RouteUnavailable, ValueError) as error:
                _LOGGER.warning(
                    "Huawei Auto Cloud enterprise discovery failed: binding=%s error=%s",
                    session.binding_id,
                    type(error).__name__,
                )
                continue
            raw_vehicle_lists[session_id] = list_result.raw_response
            raw_vehicle_profiles[session_id] = profile_result.raw_response
            raw_vehicle_management_queries[session_id] = profile_result.management_query_responses
            for item in vehicle_items:
                if not isinstance(item, dict):
                    continue
                vehicle_id = str(item.get("vehicleIdStr") or item.get("vehicleId") or "")
                if profile := profile_result.profiles.get(vehicle_id):
                    item = {**item, "profile": profile}
                vehicle = Vehicle.from_api(item)
                if vehicle.id:
                    resource_manifest = profile_result.resource_manifests.get(vehicle_id) or vehicle_resource_manifest(item)
                    discovered.append((session_id, vehicle, resource_manifest))
        existing_route_ids = _existing_route_ids(self._existing_asset)
        routes: dict[str, VehicleRoute] = {}
        runtime_vehicles: dict[str, Vehicle] = {}
        vehicle_assets: dict[str, dict[str, Any]] = {}
        resource_manifests: dict[str, dict[str, str | None]] = {}
        for session_id, vehicle, resource_manifest in discovered:
            spec = vehicle_spec_for(vehicle)
            session = sessions[session_id]
            spec_id = spec.key if spec is not None else DISCOVERED_VEHICLE_SPEC_ID
            route_id = existing_route_ids.get((vehicle.id, session.binding_id, session.enterprise_code, spec_id), str(uuid.uuid4()))
            route = VehicleRoute(route_id, vehicle.id, session.binding_id, session_id, session.enterprise_code, spec_id)
            routes[route.route_id] = route
            runtime_vehicles[route.route_id] = vehicle
            if spec is not None and resource_manifest:
                resource_manifests[vehicle.id] = resource_manifest
        if has_unroutable_authorization:
            route_id = existing_route_ids.get(
                (UNROUTABLE_VEHICLE_ID, UNROUTABLE_BINDING_ID, UNROUTABLE_ENTERPRISE_CODE, DISCOVERED_VEHICLE_SPEC_ID),
                str(uuid.uuid4()),
            )
            route = VehicleRoute(
                route_id,
                UNROUTABLE_VEHICLE_ID,
                UNROUTABLE_BINDING_ID,
                UNROUTABLE_SESSION_ID,
                UNROUTABLE_ENTERPRISE_CODE,
                DISCOVERED_VEHICLE_SPEC_ID,
            )
            routes[route.route_id] = route
            runtime_vehicles[route.route_id] = Vehicle(
                id=UNROUTABLE_VEHICLE_ID,
                name="未识别车辆网关",
                profile=VehicleProfile(enterprise_code=UNROUTABLE_ENTERPRISE_CODE),
            )
        if not routes:
            raise ValueError("no vehicles were found")
        routed_session_ids = {route.session_id for route in routes.values() if route.session_id in sessions}
        sessions = {session_id: session for session_id, session in sessions.items() if session_id in routed_session_ids}
        account = provider.clear_session_context(account)
        route_registry = RouteRegistry(account, routes, sessions)
        firmware_responses = _attach_firmware_versions(gateway_client, route_registry, routes, runtime_vehicles)
        for route_id, vehicle in runtime_vehicles.items():
            vehicle_assets[route_id] = {
                "route": asdict(routes[route_id]),
                "normalized": vehicle.as_storage(),
            }
            if route_id in firmware_responses:
                vehicle_assets[route_id]["firmware_response"] = firmware_responses[route_id]
        payload = {
            "account": {
                "phone": str(self._phone),
                "encrypted_password": encrypt_password(str(self._password), str(identity["credential_key"])),
                "huawei": {
                    "login_response": login,
                    "st_auth_response": st_auth,
                    "session": {
                        "tgc": service_token,
                        "jsessionid": huawei.jsessionid,
                        "cookies": huawei.cookies,
                    },
                },
            },
            "vehicle_gateway": {
                "vehicle_list_responses": raw_vehicle_lists,
                "vehicle_profile_responses": raw_vehicle_profiles,
                "vehicle_management_query_responses": raw_vehicle_management_queries,
                "sessions": {session_id: asdict(session) for session_id, session in sessions.items()},
            },
            "vehicles": vehicle_assets,
            "resources": {
                vehicle_id: {"manifest": manifest}
                for vehicle_id, manifest in resource_manifests.items()
            },
            "runtime": {
                "last_data": {},
                "route_errors": {},
                "firmware_next_check_at": {
                    route_id: time.time() + FIRMWARE_REFRESH_SECONDS
                    for route_id in firmware_responses
                },
            },
        }
        provider.write_asset_state(
            payload,
            {
                "user_auth_response": user_response,
                "vehicle_auth_response": vehicle_auth_responses,
                "session": provider.serialize_account_session(account),
                "cookies": provider.omp_cookies,
            },
        )
        asset_key = str(self._phone)
        return asset_key, payload

    def _clear_login_state(self, *, preserve_reauth: bool = False) -> None:
        self._phone = self._password = None
        self._provider = create_provider("huawei_omp")
        if not preserve_reauth:
            self._identity = self._identity_store = None
            self._reauth_entry = None
            self._asset_revision = 0
            self._existing_asset = None

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return HuaweiAutoCloudOptionsFlow()


def _attach_firmware_versions(
    client: VehicleGatewayClient,
    registry: RouteRegistry,
    routes: dict[str, VehicleRoute],
    vehicles: dict[str, Vehicle],
) -> dict[str, Any]:
    """Fetch each published vehicle's static software version once at login."""
    responses: dict[str, Any] = {}
    for route_id in routes:
        if routes[route_id].spec_id == DISCOVERED_VEHICLE_SPEC_ID:
            continue
        binding = binding_for_id(routes[route_id].binding_id)
        if not binding.supports(VehicleOperation.FIRMWARE):
            continue
        try:
            response = client.request(registry.request_context(route_id, VehicleOperation.FIRMWARE))
        except Exception:
            # Firmware is static enrichment only. Its failure must never undo
            # a successful Huawei/OMP login or vehicle discovery.
            _LOGGER.debug("Huawei Auto Cloud firmware version lookup failed", exc_info=True)
            continue
        responses[route_id] = response
        version = firmware_sw_version(response)
        if version:
            vehicles[route_id] = replace(vehicles[route_id], sw_version=version)
    return responses


def _existing_route_ids(payload: dict[str, Any] | None) -> dict[tuple[str, str, str, str], str]:
    """Reuse a route identity only for the exact same upstream vehicle binding."""
    vehicles = payload.get("vehicles") if isinstance(payload, dict) else None
    if not isinstance(vehicles, dict):
        return {}
    route_ids: dict[tuple[str, str, str, str], str] = {}
    for route_id, item in vehicles.items():
        route = item.get("route") if isinstance(item, dict) else None
        if not isinstance(route, dict):
            continue
        values = tuple(route.get(key) for key in ("vehicle_id", "binding_id", "enterprise_code", "spec_id"))
        if all(isinstance(value, str) and value for value in values):
            route_ids[values] = str(route_id)
    return route_ids


class HuaweiAutoCloudOptionsFlow(config_entries.OptionsFlow):
    async def async_step_init(self, user_input: dict[str, Any] | None = None):
        if user_input is not None:
            return self.async_create_entry(title="", data=user_input)
        return self.async_show_form(step_id="init", data_schema=vol.Schema({vol.Required(CONF_SCAN_INTERVAL, default=scan_interval_seconds(self.config_entry.options)): vol.All(vol.Coerce(int), vol.Range(min=MIN_SCAN_INTERVAL_SECONDS))}))


def _login_schema() -> vol.Schema:
    return vol.Schema({vol.Required("phone"): str, vol.Required("password"): str})
