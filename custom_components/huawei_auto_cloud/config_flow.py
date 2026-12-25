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
from homeassistant.helpers.selector import SelectSelector, SelectSelectorConfig, SelectSelectorMode

from .const import CONF_ASSET_KEY, CONF_PROVIDER_ID, CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_SECONDS, DISCOVERED_VEHICLE_SPEC_ID, DOMAIN, FIRMWARE_REFRESH_SECONDS, MIN_SCAN_INTERVAL_SECONDS, PROVIDER_HUAWEI_OMP, PROVIDER_QIANKUN, UNROUTABLE_BINDING_ID, UNROUTABLE_ENTERPRISE_CODE, UNROUTABLE_SESSION_ID, UNROUTABLE_VEHICLE_ID, scan_interval_seconds
from .models import Vehicle, VehicleProfile, VehicleRoute, firmware_sw_version, vehicle_resource_manifest
from .providers.base import ProviderApiError, ProviderAuthError, ProviderAuthorizationError, ProviderChallengeRequired
from .providers.registry import create_provider
from .gateway.contracts import VehicleOperation
from .gateway.bindings import DiscoverySource, binding_for_id
from .routing import RouteRegistry, RouteUnavailable
from .specs import vehicle_spec_for
from .account_asset_store import AccountAssetStore, IdentityStore, encrypt_password
from .gateway.client import VehicleGatewayApiError, VehicleGatewayClient

_LOGGER = logging.getLogger(__name__)
_QIANKUN_SNAPSHOT_PAYLOAD: dict[str, str] = {
    "airConditionPlan": "",
    "charge": "",
    "departurePlan": "",
    "door": "",
    "fuel": "",
    "hvac": "",
    "lamp": "",
    "location": "",
    "seat": "",
    "sentryPlan": "",
    "tire": "",
    "vehicleStatus": "",
    "warmCoolingBox": "",
    "welcome": "",
    "window": "",
}


class _NoVehiclesError(ValueError):
    """Login succeeded, but no vehicles were returned for the account."""


class HuaweiAutoCloudConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._phone: str | None = None
        self._password: str | None = None
        self._identity: dict[str, Any] | None = None
        self._identity_store: IdentityStore | None = None
        self._provider_id = PROVIDER_HUAWEI_OMP
        self._provider = create_provider(self._provider_id)
        self._reauth_entry: Any | None = None
        self._asset_revision: int = 0
        self._existing_asset: dict[str, Any] | None = None

    async def async_step_user(self, user_input: dict[str, Any] | None = None):
        errors: dict[str, str] = {}
        if user_input is not None:
            if self._reauth_entry is not None:
                self._provider_id = str(self._reauth_entry.data.get(CONF_PROVIDER_ID, PROVIDER_HUAWEI_OMP))
            else:
                self._provider_id = str(user_input.get(CONF_PROVIDER_ID, PROVIDER_HUAWEI_OMP))
            if self._provider_id not in {PROVIDER_HUAWEI_OMP, PROVIDER_QIANKUN}:
                errors["base"] = "invalid_auth"
                self._provider_id = PROVIDER_HUAWEI_OMP
            self._provider = create_provider(self._provider_id)
            phone = str(user_input.get("phone", "")).strip()
            password = str(user_input.get("password", ""))
            if phone and password:
                self._phone, self._password = phone, password
                if self._reauth_entry is None:
                    self._identity_store = IdentityStore(self.hass)
                    self._identity = await self._identity_store.async_get_or_create(phone, self._provider_id)
                    if self._provider_id == PROVIDER_HUAWEI_OMP:
                        await self.async_set_unique_id(phone)
                    else:
                        await self.async_set_unique_id(f"{self._provider_id}:{phone}")
                    self._abort_if_unique_id_configured()
                try:
                    if self._provider_id == PROVIDER_QIANKUN:
                        asset_key, payload = await self.hass.async_add_executor_job(self._qiankun_login, None)
                        try:
                            return await self._save_login_result(asset_key, payload)
                        finally:
                            await self._save_identity_and_clear(preserve_provider=True)
                    await self.hass.async_add_executor_job(self._request_sms)
                    return self.async_show_form(step_id="sms", data_schema=vol.Schema({vol.Required("sms_code"): str}), errors={})
                except ProviderChallengeRequired:
                    return self.async_show_form(step_id="sms", data_schema=vol.Schema({vol.Required("sms_code"): str}), errors={})
                except _NoVehiclesError:
                    errors["base"] = "no_vehicles"
                except ProviderAuthError:
                    errors["base"] = "invalid_auth"
                except Exception:
                    _LOGGER.exception("Huawei Auto Cloud login request failed")
                    errors["base"] = "cannot_connect"
                self._clear_login_state(preserve_reauth=self._reauth_entry is not None, preserve_provider=True)
            else:
                errors["base"] = "invalid_auth"
        return self.async_show_form(
            step_id="user",
            data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None),
            errors=errors,
        )

    async def async_step_reauth(self, entry_data: dict[str, Any]):
        """Reauthenticate an existing entry without creating another account asset."""
        entry_id = self.context.get("entry_id")
        get_entry = getattr(self.hass.config_entries, "async_get_entry", None)
        self._reauth_entry = get_entry(entry_id) if entry_id and get_entry else None
        asset_key = entry_data.get(CONF_ASSET_KEY)
        self._provider_id = str(entry_data.get(CONF_PROVIDER_ID, PROVIDER_HUAWEI_OMP))
        self._provider = create_provider(self._provider_id)
        if self._reauth_entry is None or not isinstance(asset_key, str) or not asset_key:
            return self.async_abort(reason="reauth_failed")
        self._identity_store = IdentityStore(self.hass)
        self._identity = await self._identity_store.async_get_or_create(asset_key, self._provider_id)
        store = AccountAssetStore(self.hass, asset_key, self._provider_id)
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
            login = self._qiankun_login if self._provider_id == PROVIDER_QIANKUN else self._login
            asset_key, payload = await self.hass.async_add_executor_job(login, sms_code)
            return await self._save_login_result(asset_key, payload)
        except _NoVehiclesError:
            return self.async_show_form(step_id="user", data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None), errors={"base": "no_vehicles"})
        except ProviderAuthError:
            return self.async_show_form(step_id="user", data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None), errors={"base": "invalid_auth"})
        except ProviderApiError as error:
            _LOGGER.warning(
                "Huawei Auto Cloud provider login request failed: status=%s response=%s redirect=%s",
                error.status,
                error.response,
                error.response_headers.get("Location"),
            )
            return self.async_show_form(step_id="user", data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None), errors={"base": "cannot_connect"})
        except (ValueError, RuntimeError):
            _LOGGER.exception("Huawei Auto Cloud provider login failed")
            return self.async_show_form(step_id="user", data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None), errors={"base": "cannot_connect"})
        except Exception:
            # A config flow must never let a storage or framework exception
            # escape as Home Assistant's opaque "Unknown error occurred" UI.
            # The traceback remains available locally for diagnosis.
            _LOGGER.exception("Huawei Auto Cloud provider login failed unexpectedly")
            return self.async_show_form(step_id="user", data_schema=_login_schema(self._provider_id, locked=self._reauth_entry is not None), errors={"base": "cannot_connect"})
        finally:
            await self._save_identity_and_clear(preserve_provider=True)

    async def _save_login_result(self, asset_key: str, payload: dict[str, Any]):
        assert self._identity is not None
        store = AccountAssetStore(self.hass, asset_key, self._provider_id)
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
                data_updates={CONF_ASSET_KEY: asset_key, CONF_PROVIDER_ID: self._provider_id},
                reason="reauth_successful",
            )
        title = "Huawei Auto Cloud (乾崑)" if self._provider_id == PROVIDER_QIANKUN else "Huawei Auto Cloud"
        return self.async_create_entry(
            title=title,
            data={CONF_ASSET_KEY: asset_key, CONF_PROVIDER_ID: self._provider_id},
            options={CONF_SCAN_INTERVAL: DEFAULT_SCAN_INTERVAL_SECONDS},
        )

    async def _save_identity_and_clear(self, *, preserve_provider: bool = False) -> None:
        if self._identity_store is not None and self._identity is not None:
            try:
                await self._identity_store.async_save(self._identity)
            except Exception:
                _LOGGER.exception("Huawei Auto Cloud could not persist device identity")
        self._clear_login_state(preserve_reauth=self._reauth_entry is not None, preserve_provider=preserve_provider)

    def _request_sms(self) -> None:
        if not self._identity or not self._phone:
            raise RuntimeError("login state is incomplete")
        self._provider.request_sms(phone=self._phone, identity=self._identity)

    def _qiankun_login(self, sms_code: str | None) -> tuple[str, dict[str, Any]]:
        if not self._identity or self._phone is None or self._password is None:
            raise RuntimeError("login state is incomplete")
        result = self._provider.login_and_discover(
            phone=self._phone,
            password=self._password,
            identity=self._identity,
            sms_code=sms_code,
        )
        session = result.session
        profiles = result.profile_result.profiles
        vehicles: dict[str, dict[str, Any]] = {}
        routes: dict[str, VehicleRoute] = {}
        existing_route_ids = _existing_route_ids(self._existing_asset)
        for item in result.list_result.items:
            vehicle_id = str(item.get("vehicleIdStr") or item.get("vehicleId") or "")
            if not vehicle_id:
                continue
            merged = {**item, "profile": profiles[vehicle_id]} if vehicle_id in profiles else item
            vehicle = Vehicle.from_api(merged)
            if not vehicle.id:
                continue
            route_id = existing_route_ids.get(
                (vehicle.id, session.binding_id, session.enterprise_code, DISCOVERED_VEHICLE_SPEC_ID),
                str(uuid.uuid4()),
            )
            route = VehicleRoute(
                route_id,
                vehicle.id,
                session.binding_id,
                session.session_id,
                session.enterprise_code,
                DISCOVERED_VEHICLE_SPEC_ID,
            )
            routes[route_id] = route
            vehicles[route_id] = {"route": asdict(route), "normalized": vehicle.as_storage()}
        if not routes:
            raise _NoVehiclesError("no vehicles were found")
        sessions = {session.session_id: session}
        route_registry = RouteRegistry(result.state, routes, sessions)
        initial_snapshots: dict[str, Any] = {}
        for route_id in routes:
            try:
                snapshot = self._provider.gateway_client.request(
                    route_registry.request_context(route_id, VehicleOperation.DYNAMIC_INFOS),
                    payload=dict(_QIANKUN_SNAPSHOT_PAYLOAD),
                )
            except Exception:
                _LOGGER.debug("Qiankun initial read-only dynamic snapshot skipped", exc_info=True)
                continue
            if isinstance(snapshot, dict) and snapshot:
                initial_snapshots[route_id] = snapshot
        payload: dict[str, Any] = {
            "account": {
                "phone": str(self._phone),
                "encrypted_password": encrypt_password(str(self._password), str(self._identity["credential_key"])),
            },
            "vehicle_gateway": {
                "vehicle_list_responses": {session.session_id: result.list_result.raw_response},
                "vehicle_profile_responses": {session.session_id: result.profile_result.raw_response},
                "vehicle_management_query_responses": {session.session_id: result.profile_result.management_query_responses},
                "sessions": {session.session_id: asdict(session)},
            },
            "vehicles": vehicles,
            "resources": {},
            "runtime": {"last_data": initial_snapshots, "route_errors": {}, "firmware_next_check_at": {}},
        }
        self._provider.write_asset_state(
            payload,
            {"session": self._provider.serialize_account_session(result.state), "cookies": self._provider.omp_cookies},
        )
        return str(self._phone), payload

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
            raise _NoVehiclesError("no vehicles were found")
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

    def _clear_login_state(self, *, preserve_reauth: bool = False, preserve_provider: bool = False) -> None:
        self._phone = self._password = None
        if not preserve_reauth and not preserve_provider:
            self._provider_id = PROVIDER_HUAWEI_OMP
        self._provider = create_provider(self._provider_id)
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


def _login_schema(provider_id: str = PROVIDER_HUAWEI_OMP, *, locked: bool = False) -> vol.Schema:
    fields: dict[Any, Any] = {}
    if not locked:
        fields[vol.Optional(CONF_PROVIDER_ID, default=provider_id)] = SelectSelector(
            SelectSelectorConfig(
                options=[PROVIDER_HUAWEI_OMP, PROVIDER_QIANKUN],
                mode=SelectSelectorMode.DROPDOWN,
                translation_key=CONF_PROVIDER_ID,
            )
        )
    fields[vol.Required("phone")] = str
    fields[vol.Required("password")] = str
    return vol.Schema(fields)
