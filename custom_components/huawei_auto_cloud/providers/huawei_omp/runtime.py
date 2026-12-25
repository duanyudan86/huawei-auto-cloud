"""OMP account and IVCS vehicle-gateway authorization transitions."""

from __future__ import annotations

import uuid
from dataclasses import replace
from typing import Any, Mapping

from .auth import (
    extract_credentials,
    extract_enterprise_authorizations,
    extract_refreshed_enterprise_authorization,
    _find_vehicle_tokens,
)
from ...models import VehicleGatewaySession
from .models import AccountSession
from .client import OmpApiError, OmpClient
from ...gateway.bindings import OMP_BINDINGS, HuaweiOmpBinding, IvcsBinding
from ...gateway.client import VehicleGatewayClient
from ...gateway.discovery import ProfileFetchResult, VehicleListResult, fetch_profiles, fetch_vehicle_list
from .huawei_auth import HuaweiAuthError, HuaweiIosAuthClient
from .auth import P256KeyPair, session_key_status as _session_key_status
from ...account_asset_store import encrypt_password
from ..base import ProviderAuthorizationError


class OmpAuthorizationError(ProviderAuthorizationError):
    pass


def vehicle_authorization_bindings() -> tuple[HuaweiOmpBinding, ...]:
    """Return the finite enterprise bindings used for vehicle authorization."""
    return tuple(OMP_BINDINGS.values())


def has_unroutable_vehicle_authorization(response: object) -> bool:
    """Whether OMP returned a vehicle token with no registered gateway."""
    registered_codes = {binding.enterprise_code for binding in OMP_BINDINGS.values()}
    for token in _find_vehicle_tokens(response):
        if not isinstance(token, Mapping):
            continue
        authorization = token.get("accessToken")
        enterprise_code = token.get("enterpriseCode")
        if isinstance(authorization, str) and authorization and (
            not isinstance(enterprise_code, str)
            or not enterprise_code
            or enterprise_code not in registered_codes
        ):
            return True
    return False


def create_vehicle_gateway_sessions(response: object) -> dict[str, VehicleGatewaySession]:
    """Build IVCS sessions only from explicit, registered token records.

    This is intentionally limited to manufacturers whose initial authorization
    is represented by the existing OMP ``vehicle_auth`` response. A new
    manufacturer requiring an explicit EC bootstrap or another auth exchange
    needs a separate verified authorization design; do not add token probing
    or fallback behavior here.
    """
    authorizations = extract_enterprise_authorizations(response)
    sessions: dict[str, VehicleGatewaySession] = {}
    for binding in OMP_BINDINGS.values():
        authorization = authorizations.get(binding.enterprise_code)
        if authorization:
            session_id = f"{binding.binding_id}:{uuid.uuid4()}"
            sessions[session_id] = VehicleGatewaySession(
                session_id=session_id,
                binding_id=binding.binding_id,
                enterprise_code=binding.enterprise_code,
                authorization=authorization,
                generation=1,
            )
    if not sessions:
        raise OmpAuthorizationError("vehicle authorization did not contain a registered enterprise token")
    return sessions


def refresh_vehicle_gateway_session(client: OmpClient, account: AccountSession, session: VehicleGatewaySession) -> VehicleGatewaySession:
    """Replace one scope only; callers retain all unrelated sessions unchanged."""
    response = client.vehicle_refresh(
        xid=account.xid,
        device_id=account.omp_device_id,
        user_id=account.omp_user_id,
        enterprise_code=session.enterprise_code,
        native_device_model=account.native_device_model,
    )
    authorization = extract_refreshed_enterprise_authorization(response, session.enterprise_code)
    if not authorization:
        raise OmpAuthorizationError("vehicle gateway refresh did not return its authorization")
    return replace(session, authorization=authorization, generation=session.generation + 1)


def refresh_vehicle_gateway_sessions(
    client: OmpClient,
    account: AccountSession,
    sessions: Mapping[str, VehicleGatewaySession],
) -> tuple[dict[str, VehicleGatewaySession], dict[str, str]]:
    """Refresh every IVCS scope independently and retain successful results."""
    refreshed: dict[str, VehicleGatewaySession] = {}
    failures: dict[str, str] = {}
    for session_id, session in sessions.items():
        try:
            refreshed[session_id] = refresh_vehicle_gateway_session(client, account, session)
        except (OmpApiError, OmpAuthorizationError) as error:
            failures[session_id] = type(error).__name__
    return refreshed, failures


def refresh_account_session(client: OmpClient, account: AccountSession) -> AccountSession:
    """Refresh the shared account material and invalidate all vehicle scopes."""
    response = client.refresh_user_token(
        account.access_token,
        account.refresh_token,
        device_id=account.omp_device_id,
        xid=account.xid,
        user_id=account.omp_user_id,
        native_device_model=account.native_device_model,
    )
    credentials = extract_credentials(response)
    required = (credentials.get("access_token"), credentials.get("refresh_token"), credentials.get("xid"))
    if not all(isinstance(value, str) and value for value in required):
        raise OmpAuthorizationError("account refresh did not return a usable OMP session")
    user_info = credentials.get("user_info")
    user_id = user_info.get("userId") if isinstance(user_info, Mapping) else account.omp_user_id
    return replace(
        account,
        account_generation=account.account_generation + 1,
        access_token=str(credentials["access_token"]),
        refresh_token=str(credentials["refresh_token"]),
        xid=str(credentials["xid"]),
        omp_user_id=str(user_id),
    )


class HuaweiOmpProvider:
    """Own the Huawei OMP runtime and expose its gateway handoff."""

    provider_id = "huawei_omp"

    def __init__(
        self,
        *,
        client: OmpClient | None = None,
        gateway_client: VehicleGatewayClient | None = None,
    ) -> None:
        self.client = client or OmpClient()
        self.gateway_client = gateway_client or VehicleGatewayClient()
        self._huawei_client: HuaweiIosAuthClient | None = None

    def request_sms(self, *, phone: str, identity: Mapping[str, Any]) -> None:
        self._huawei_client = HuaweiIosAuthClient(
            device_id=str(identity["device_id"]),
            device_model=str(identity["device_model"]),
            native_device_model=str(identity["native_device_model"]),
        )
        self._huawei_client.request_sms(phone)

    def prepare_login(
        self,
        *,
        phone: str,
        password: str,
        sms_code: str,
        identity: dict[str, Any],
    ) -> dict[str, Any]:
        huawei = self._huawei_client or HuaweiIosAuthClient(device_id=str(identity["device_id"]))
        login = huawei.login_with_sms_password(phone, sms_code, password)
        service_token = login.get("TGC")
        if not service_token:
            raise ValueError("Huawei login did not return a service token")
        st_auth = huawei.st_auth(service_token)
        huawei_user_id = login.get("userID") or (st_auth.get("userID") if isinstance(st_auth, dict) else None)
        if not huawei_user_id:
            raise ValueError("Huawei login did not return a user identity")
        known_user = identity.get("huawei_user_id")
        if known_user and str(known_user) != str(huawei_user_id):
            raise ValueError("Huawei account does not match this integration identity")
        identity["huawei_user_id"] = str(huawei_user_id)
        pair = P256KeyPair.from_storage(identity) or P256KeyPair.generate()
        huawei.set_asym_public_key(str(huawei_user_id), service_token, pair)
        identity.update(pair.as_storage())
        return {
            "login": login,
            "st_auth": st_auth,
            "service_token": service_token,
            "user_id": str(huawei_user_id),
            "auth_client": huawei,
        }

    @staticmethod
    def session_key_status(response: object) -> str | None:
        return _session_key_status(response)

    @staticmethod
    def credentials(response: object) -> dict[str, Any]:
        return extract_credentials(response)

    @staticmethod
    def safe_response_shape(response: object) -> dict[str, Any]:
        from .client import safe_response_shape

        return safe_response_shape(response)

    def read_asset_state(self, payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
        states = payload.get("provider_state") if isinstance(payload, Mapping) else None
        if isinstance(states, Mapping) and isinstance(states.get(self.provider_id), Mapping):
            return states[self.provider_id]
        legacy = payload.get("omp") if isinstance(payload, Mapping) else None
        return legacy if isinstance(legacy, Mapping) else None

    def write_asset_state(self, payload: dict[str, Any], state: Mapping[str, Any]) -> None:
        provider_states = payload.setdefault("provider_state", {})
        if not isinstance(provider_states, dict):
            provider_states = {}
            payload["provider_state"] = provider_states
        provider_states[self.provider_id] = dict(state)
        # Keep the legacy Huawei shape during the migration window.
        payload["omp"] = dict(state)

    def create_account_session(
        self,
        credentials: Mapping[str, Any],
        user_id: str,
        identity: Mapping[str, Any],
    ) -> AccountSession:
        return AccountSession(
            account_generation=1,
            access_token=str(credentials["access_token"]),
            refresh_token=str(credentials["refresh_token"]),
            xid=str(credentials["xid"]),
            omp_user_id=str(user_id),
            omp_device_id=str(identity["omp_device_id"]),
            ivcs_device_id=str(identity["ivcs_device_id"]),
            native_device_model=str(identity["native_device_model"]),
            session_context="",
        )

    def load_account_session(self, state: Mapping[str, Any]) -> AccountSession:
        return AccountSession(**dict(state))

    @staticmethod
    def serialize_account_session(account: AccountSession) -> dict[str, Any]:
        from dataclasses import asdict

        return asdict(account)

    @staticmethod
    def clear_session_context(account: AccountSession) -> AccountSession:
        return replace(account, session_context="")

    @staticmethod
    def vehicle_authorization_bindings() -> tuple[IvcsBinding, ...]:
        return vehicle_authorization_bindings()

    @staticmethod
    def create_vehicle_gateway_sessions(response: object) -> dict[str, VehicleGatewaySession]:
        return create_vehicle_gateway_sessions(response)

    @staticmethod
    def has_unroutable_vehicle_authorization(response: object) -> bool:
        return has_unroutable_vehicle_authorization(response)

    def refresh_account_session(self, account: AccountSession) -> AccountSession:
        return refresh_account_session(self.client, account)

    def refresh_vehicle_gateway_session(
        self,
        account: AccountSession,
        session: VehicleGatewaySession,
    ) -> VehicleGatewaySession:
        return refresh_vehicle_gateway_session(self.client, account, session)

    def refresh_vehicle_gateway_sessions(
        self,
        account: AccountSession,
        sessions: Mapping[str, VehicleGatewaySession],
    ) -> tuple[dict[str, VehicleGatewaySession], dict[str, str]]:
        return refresh_vehicle_gateway_sessions(self.client, account, sessions)

    @property
    def omp_cookies(self) -> dict[str, str]:
        return self.client.omp_cookies

    def set_omp_cookies(self, cookies: Mapping[str, str]) -> None:
        self.client.set_omp_cookies(cookies)

    def user_auth(self, auth_code: str, **kwargs: Any) -> Any:
        return self.client.user_auth(auth_code, **kwargs)

    def force_login(self, **kwargs: Any) -> Any:
        return self.client.force_login(**kwargs)

    def vehicle_auth(self, *, account: AccountSession, enterprise_code: str) -> Any:
        return self.client.vehicle_auth(
            xid=account.xid,
            device_id=account.omp_device_id,
            user_id=account.omp_user_id,
            enterprise_code=enterprise_code,
            native_device_model=account.native_device_model,
        )

    def fetch_management_list(self, account: AccountSession, session: VehicleGatewaySession) -> Any:
        return self.client.vehicle_management_list(
            xid=account.xid,
            device_id=account.omp_device_id,
            user_id=account.omp_user_id,
            enterprise_code=session.enterprise_code,
            native_device_model=account.native_device_model,
        )

    def fetch_management_query(
        self,
        vehicle_id: str,
        account: AccountSession,
        session: VehicleGatewaySession,
    ) -> Any:
        return self.client.vehicle_management_query(
            vehicle_id=vehicle_id,
            xid=account.xid,
            device_id=account.omp_device_id,
            user_id=account.omp_user_id,
            enterprise_code=session.enterprise_code,
            native_device_model=account.native_device_model,
        )

    def fetch_vehicle_list(
        self,
        binding: IvcsBinding,
        account: AccountSession,
        session: VehicleGatewaySession,
    ) -> VehicleListResult:
        return fetch_vehicle_list(binding, self, self.gateway_client, account, session)

    def fetch_profiles(
        self,
        binding: IvcsBinding,
        account: AccountSession,
        session: VehicleGatewaySession,
        vehicle_items: list[dict[str, Any]],
        *,
        list_response: Any | None = None,
    ) -> ProfileFetchResult:
        return fetch_profiles(
            binding,
            self,
            self.gateway_client,
            account,
            session,
            vehicle_items,
            list_response=list_response,
        )
