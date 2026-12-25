"""乾崑 account authentication and SGMW vehicle discovery runtime."""

from __future__ import annotations

from dataclasses import replace
import time
import uuid
from typing import Any, Mapping

from ...gateway.bindings import SGMW_BINDING, IvcsBinding
from ...gateway.client import VehicleGatewayClient
from ...gateway.discovery import ProfileFetchResult, VehicleListResult, fetch_profiles, fetch_vehicle_list
from ...models import VehicleGatewaySession
from ..base import ProviderApiError, ProviderAuthorizationError, ProviderChallengeRequired
from .client import (
    ACCOUNT_ORIGIN, CLIENT_21_ID, CLIENT_21_SCOPES, CLIENT_21_SECRET,
    CLIENT_42_ID, CLIENT_42_SCOPES, CLIENT_42_SECRET,
    CLIENT_7_ID, CLIENT_7_SCOPES, CLIENT_7_SECRET,
    QIANKUN_ORIGIN, SGMW_ORIGIN, QiankunApiError, QiankunClient,
)
from .models import QiankunState

_APP_TOKEN_REFRESH_LEAD_SECONDS = 300


class QiankunSmsRequired(ProviderChallengeRequired):
    """Password login requires the user to enter the SMS code."""


class QiankunProvider:
    """Own the complete Qiankun authentication chain and SGMW handoff."""

    provider_id = "qiankun"

    def __init__(self, *, client: QiankunClient | None = None, gateway_client: VehicleGatewayClient | None = None) -> None:
        self.client = client or QiankunClient()
        self.gateway_client = gateway_client or VehicleGatewayClient()
        self._state: QiankunState | None = None
        self._account_app_response: dict[str, Any] | None = None
        self._qiankun_app_response: dict[str, Any] | None = None
        self._sgmw_app_response: dict[str, Any] | None = None

    def request_sms(self, *, phone: str, identity: Mapping[str, Any]) -> None:
        account_app, _ = self._ensure_account_app_token(str(identity["device_id"]))
        self.client.request_sms(phone, str(identity["device_id"]), account_app)

    def login_and_discover(
        self, *, phone: str, password: str, identity: Mapping[str, Any], sms_code: str | None = None,
    ) -> "QiankunDiscoveryResult":
        state, session = self._authenticate(
            phone=phone,
            password=password,
            device_id=str(identity["device_id"]),
            ivcs_device_id=str(identity["ivcs_device_id"]),
            sms_code=sms_code,
            account_generation=1,
            allow_sms_challenge=True,
        )
        list_result = fetch_vehicle_list(SGMW_BINDING, self, self.gateway_client, state, session)
        profile_result = fetch_profiles(SGMW_BINDING, self, self.gateway_client, state, session, list_result.items)
        return QiankunDiscoveryResult(state, session, list_result, profile_result)

    def _authenticate(
        self,
        *,
        phone: str,
        password: str,
        device_id: str,
        ivcs_device_id: str,
        sms_code: str | None,
        account_generation: int,
        allow_sms_challenge: bool,
    ) -> tuple[QiankunState, VehicleGatewaySession]:
        device = {"id": device_id, "model": "iPhone", "type": 1}
        qiankun_app, qiankun_app_exp = self._ensure_qiankun_app_token(device_id)
        account_app, account_app_exp = self._ensure_account_app_token(device_id)
        for agreement_type in (1, 2):
            self.client.privacy_query(device_id, account_app, agreement_type, "005")
        if sms_code is None:
            status, response = self.client.account_password_login(phone, password, device, account_app)
            if status >= 300:
                if status == 400 and allow_sms_challenge:
                    self.client.request_sms(phone, device_id, account_app)
                    raise QiankunSmsRequired("Qiankun password login requires SMS verification")
                raise QiankunApiError(status, response)
            if not isinstance(response, dict):
                raise QiankunApiError(status, response)
            account_response = response
        else:
            account_response = self.client.account_sms_login(phone, sms_code, device, account_app)
        account_token = _required_token(account_response, "account login")
        account_id = str(account_response.get("accountId") or "")
        if not account_id:
            raise ProviderAuthorizationError("Qiankun account login did not return accountId")

        self.client.unified_account_base(device_id, account_token)
        privacy_responses = []
        for app_id, agreement_type in (("005", 1), ("005", 2), ("001", 1), ("001", 2)):
            response = self.client.privacy_query(device_id, account_app, agreement_type, app_id)
            if isinstance(response, dict):
                privacy_responses.append(response)
        for privacy in privacy_responses:
            self.client.privacy_sign(device_id, account_token, privacy)

        # The app performs this base-session read again after privacy signing;
        # the following OAuth grant is rejected on some accounts without it.
        self.client.unified_account_base(device_id, account_token)
        first_code = self.client.oauth_code(device_id, account_token, str(CLIENT_42_ID))
        qiankun_response = self.client.qiankun_login(device, qiankun_app, first_code)
        second_code = self.client.oauth_code(device_id, account_token, "50")
        sgmw_app, sgmw_app_exp = self._ensure_sgmw_app_token(device_id)
        vehicle_response = self.client.sgmw_login(device, sgmw_app, second_code)
        vehicle_token = _required_token(vehicle_response, "SGMW VCAM login")
        vehicle_expires_at = _optional_expires_at(vehicle_response)

        state = QiankunState(
            account_generation=account_generation,
            access_token=account_token,
            refresh_token=_required_refresh_token(account_response, "account login"),
            account_id=account_id,
            ivcs_device_id=ivcs_device_id,
            device_id=device_id,
            qiankun_access_token=_required_token(qiankun_response, "Qiankun app login"),
            qiankun_refresh_token=_required_refresh_token(qiankun_response, "Qiankun app login"),
            vehicle_access_token=vehicle_token,
            vehicle_refresh_token=_required_refresh_token(vehicle_response, "SGMW VCAM login"),
            account_app_token=account_app,
            qiankun_app_token=qiankun_app,
            sgmw_app_token=sgmw_app,
            account_expires_at=_optional_expires_at(account_response),
            qiankun_expires_at=_optional_expires_at(qiankun_response),
            vehicle_expires_at=vehicle_expires_at,
            account_app_expires_at=account_app_exp,
            qiankun_app_expires_at=qiankun_app_exp,
            sgmw_app_expires_at=sgmw_app_exp,
        )
        session = VehicleGatewaySession(
            session_id=f"{SGMW_BINDING.binding_id}:{uuid.uuid4()}",
            binding_id=SGMW_BINDING.binding_id,
            enterprise_code=SGMW_BINDING.enterprise_code,
            authorization=vehicle_token,
            generation=1,
            expires_at=vehicle_expires_at,
        )
        self._state = state
        return state, session

    def read_asset_state(self, payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
        states = payload.get("provider_state") if isinstance(payload, Mapping) else None
        state = states.get(self.provider_id) if isinstance(states, Mapping) else None
        return state if isinstance(state, Mapping) else None

    def write_asset_state(self, payload: dict[str, Any], state: Mapping[str, Any]) -> None:
        provider_states = payload.setdefault("provider_state", {})
        if not isinstance(provider_states, dict):
            provider_states = {}
            payload["provider_state"] = provider_states
        provider_states[self.provider_id] = dict(state)

    def create_account_session(self, credentials: Mapping[str, Any], user_id: str, identity: Mapping[str, Any]) -> QiankunState:
        return QiankunState.from_storage(credentials)

    def load_account_session(self, state: Mapping[str, Any]) -> QiankunState:
        loaded = QiankunState.from_storage(state)
        self._state = loaded
        if loaded.account_app_token and loaded.account_app_expires_at is not None:
            self._account_app_response = {"accessToken": loaded.account_app_token, "expiresAt": loaded.account_app_expires_at}
        if loaded.qiankun_app_token and loaded.qiankun_app_expires_at is not None:
            self._qiankun_app_response = {"accessToken": loaded.qiankun_app_token, "expiresAt": loaded.qiankun_app_expires_at}
        if loaded.sgmw_app_token and loaded.sgmw_app_expires_at is not None:
            self._sgmw_app_response = {"accessToken": loaded.sgmw_app_token, "expiresAt": loaded.sgmw_app_expires_at}
        return loaded

    def serialize_account_session(self, account: QiankunState) -> dict[str, Any]:
        # Vehicle refresh rotates its own refresh token without replacing the
        # shared account object held by the coordinator.
        return (self._state or account).as_storage()

    @staticmethod
    def clear_session_context(account: QiankunState) -> QiankunState:
        return account

    @staticmethod
    def vehicle_authorization_bindings() -> tuple[IvcsBinding, ...]:
        return (SGMW_BINDING,)

    def refresh_account_session(self, account: QiankunState) -> QiankunState:
        state = self._state or account
        app_token, app_exp = self._ensure_account_app_token(state.device_id)
        try:
            response = self.client.refresh_account_token(state.device_id, state.account_id, state.refresh_token, app_token)
        except QiankunApiError as error:
            if error.status == 401:
                app_token, app_exp = self._ensure_account_app_token(state.device_id, force=True)
                try:
                    response = self.client.refresh_account_token(
                        state.device_id, state.account_id, state.refresh_token, app_token
                    )
                except QiankunApiError as retry_error:
                    if retry_error.status in {400, 401, 403}:
                        raise ProviderAuthorizationError("Qiankun account refresh token expired") from retry_error
                    raise
            elif error.status in {400, 403}:
                raise ProviderAuthorizationError("Qiankun account refresh token expired") from error
            else:
                raise
        refreshed = replace(
            state,
            account_generation=state.account_generation + 1,
            access_token=_required_token(response, "account refresh"),
            refresh_token=_required_refresh_token(response, "account refresh"),
            account_app_token=app_token,
            account_expires_at=_optional_expires_at(response),
            account_app_expires_at=app_exp,
        )
        self._state = refreshed
        return refreshed

    def refresh_vehicle_gateway_session(self, account: QiankunState, session: VehicleGatewaySession) -> VehicleGatewaySession:
        state = self._state or account
        app_token, app_exp = self._ensure_sgmw_app_token(state.device_id)
        try:
            response = self.client.refresh_app_token(SGMW_ORIGIN, state.device_id, state.vehicle_refresh_token, app_token)
        except QiankunApiError as error:
            if error.status != 401:
                raise
            app_token, app_exp = self._ensure_sgmw_app_token(state.device_id, force=True)
            response = self.client.refresh_app_token(SGMW_ORIGIN, state.device_id, state.vehicle_refresh_token, app_token)
        access_token = _required_token(response, "SGMW vehicle refresh")
        refresh_token = _required_refresh_token(response, "SGMW vehicle refresh")
        expires_at = _optional_expires_at(response)
        self._state = replace(
            state,
            vehicle_access_token=access_token,
            vehicle_refresh_token=refresh_token,
            sgmw_app_token=app_token,
            vehicle_expires_at=expires_at,
            sgmw_app_expires_at=app_exp,
        )
        return replace(session, authorization=access_token, generation=session.generation + 1, expires_at=expires_at)

    def refresh_vehicle_gateway_sessions(
        self, account: QiankunState, sessions: Mapping[str, VehicleGatewaySession]
    ) -> tuple[dict[str, VehicleGatewaySession], dict[str, str]]:
        refreshed: dict[str, VehicleGatewaySession] = {}
        failures: dict[str, str] = {}
        for session_id, session in sessions.items():
            try:
                refreshed[session_id] = self.refresh_vehicle_gateway_session(account, session)
            except (ProviderApiError, ProviderAuthorizationError) as error:
                failures[session_id] = type(error).__name__
        return refreshed, failures

    def rebuild_vehicle_gateway_sessions(
        self, account: QiankunState, sessions: Mapping[str, VehicleGatewaySession]
    ) -> tuple[dict[str, VehicleGatewaySession], dict[str, str]]:
        """Re-exchange SGMW VCAM session from the refreshed unified account token."""
        state = self._state or account
        device = {"id": state.device_id, "model": "iPhone", "type": 1}
        try:
            second_code = self.client.oauth_code(state.device_id, state.access_token, "50")
            sgmw_app, sgmw_app_exp = self._ensure_sgmw_app_token(state.device_id)
            try:
                vehicle_response = self.client.sgmw_login(device, sgmw_app, second_code)
            except QiankunApiError as error:
                if error.status != 401:
                    raise
                sgmw_app, sgmw_app_exp = self._ensure_sgmw_app_token(state.device_id, force=True)
                vehicle_response = self.client.sgmw_login(device, sgmw_app, second_code)
            vehicle_token = _required_token(vehicle_response, "SGMW VCAM re-login")
            vehicle_refresh = _required_refresh_token(vehicle_response, "SGMW VCAM re-login")
            vehicle_expires_at = _optional_expires_at(vehicle_response)
        except (ProviderApiError, ProviderAuthorizationError) as error:
            return {}, {session_id: type(error).__name__ for session_id in sessions}

        self._state = replace(
            state,
            vehicle_access_token=vehicle_token,
            vehicle_refresh_token=vehicle_refresh,
            sgmw_app_token=sgmw_app,
            vehicle_expires_at=vehicle_expires_at,
            sgmw_app_expires_at=sgmw_app_exp,
        )
        refreshed = {
            session_id: replace(session, authorization=vehicle_token, expires_at=vehicle_expires_at)
            for session_id, session in sessions.items()
            if session.binding_id == SGMW_BINDING.binding_id
        }
        return refreshed, {}

    def relogin_with_password(
        self,
        account: QiankunState,
        *,
        phone: str,
        password: str,
        sessions: Mapping[str, VehicleGatewaySession],
    ) -> tuple[QiankunState, dict[str, VehicleGatewaySession]]:
        """Last-resort single-shot password relogin when all refresh tokens expire."""
        state = self._state or account
        self._account_app_response = None
        self._qiankun_app_response = None
        self._sgmw_app_response = None
        new_state, new_session = self._authenticate(
            phone=phone,
            password=password,
            device_id=state.device_id,
            ivcs_device_id=state.ivcs_device_id,
            sms_code=None,
            account_generation=state.account_generation + 1,
            allow_sms_challenge=False,
        )
        rebuilt = {
            session_id: replace(
                old_session,
                authorization=new_session.authorization,
                generation=old_session.generation + 1,
                expires_at=new_session.expires_at,
            )
            for session_id, old_session in sessions.items()
            if old_session.binding_id == SGMW_BINDING.binding_id
        }
        return new_state, rebuilt

    def vehicle_auth(self, *, account: QiankunState, enterprise_code: str) -> Any:
        raise ProviderAuthorizationError(f"{self.provider_id} does not use OMP vehicle_auth")

    def fetch_vehicle_list(self, binding: IvcsBinding, account: QiankunState, session: VehicleGatewaySession) -> VehicleListResult:
        return fetch_vehicle_list(binding, self, self.gateway_client, account, session)

    def fetch_profiles(
        self, binding: IvcsBinding, account: QiankunState, session: VehicleGatewaySession,
        vehicle_items: list[dict[str, Any]], *, list_response: Any | None = None,
    ) -> ProfileFetchResult:
        return fetch_profiles(binding, self, self.gateway_client, account, session, vehicle_items, list_response=list_response)

    def set_omp_cookies(self, cookies: Mapping[str, Any]) -> None:
        self.client.set_cookies(cookies)

    @property
    def omp_cookies(self) -> dict[str, Any]:
        return self.client.cookies

    def _ensure_account_app_token(self, device_id: str, *, force: bool = False) -> tuple[str, int | float | None]:
        if force or _needs_app_token_refresh(self._account_app_response):
            self._account_app_response = self.client.app_token(ACCOUNT_ORIGIN, CLIENT_42_ID, CLIENT_42_SECRET, CLIENT_42_SCOPES, device_id)
        return _required_token(self._account_app_response, "account app token"), _optional_expires_at(self._account_app_response)

    def _ensure_qiankun_app_token(self, device_id: str, *, force: bool = False) -> tuple[str, int | float | None]:
        if force or _needs_app_token_refresh(self._qiankun_app_response):
            self._qiankun_app_response = self.client.app_token(QIANKUN_ORIGIN, CLIENT_7_ID, CLIENT_7_SECRET, CLIENT_7_SCOPES, device_id)
        return _required_token(self._qiankun_app_response, "Qiankun app token"), _optional_expires_at(self._qiankun_app_response)

    def _ensure_sgmw_app_token(self, device_id: str, *, force: bool = False) -> tuple[str, int | float | None]:
        if force or _needs_app_token_refresh(self._sgmw_app_response):
            self._sgmw_app_response = self.client.app_token(SGMW_ORIGIN, CLIENT_21_ID, CLIENT_21_SECRET, CLIENT_21_SCOPES, device_id)
        return _required_token(self._sgmw_app_response, "SGMW app token"), _optional_expires_at(self._sgmw_app_response)


class QiankunDiscoveryResult:
    def __init__(self, state: QiankunState, session: VehicleGatewaySession, list_result: VehicleListResult, profile_result: ProfileFetchResult) -> None:
        self.state = state
        self.session = session
        self.list_result = list_result
        self.profile_result = profile_result


def _needs_app_token_refresh(response: Mapping[str, Any] | None) -> bool:
    if not isinstance(response, Mapping) or not isinstance(response.get("accessToken"), str) or not response["accessToken"]:
        return True
    expires_at = _optional_expires_at(response)
    if expires_at is None:
        return False
    return time.time() + _APP_TOKEN_REFRESH_LEAD_SECONDS >= expires_at


def _optional_expires_at(response: Mapping[str, Any] | None) -> int | float | None:
    if not isinstance(response, Mapping):
        return None
    value = response.get("expiresAt")
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _required_token(response: Mapping[str, Any], stage: str) -> str:
    value = response.get("accessToken")
    if not isinstance(value, str) or not value:
        raise ProviderAuthorizationError(f"{stage} did not return accessToken")
    return value


def _required_refresh_token(response: Mapping[str, Any], stage: str) -> str:
    value = response.get("refreshToken")
    if not isinstance(value, str) or not value:
        raise ProviderAuthorizationError(f"{stage} did not return refreshToken")
    return value
