"""Small runtime boundary shared by independently maintained providers."""

from __future__ import annotations

from typing import Any, Mapping, Protocol


class ProviderAuthError(RuntimeError):
    """Provider credentials were rejected."""


class ProviderChallengeRequired(ProviderAuthError):
    """Provider needs an additional user-entered authentication challenge."""


class ProviderApiError(RuntimeError):
    """Provider HTTP/API request failed."""


class ProviderAuthorizationError(RuntimeError):
    """Provider authorization material was incomplete or unusable."""


class ProviderRuntime(Protocol):
    """Provider-owned multi-step authentication/runtime boundary."""

    provider_id: str

    def user_auth(self, auth_code: str, **kwargs: Any) -> Any:
        ...

    def force_login(self, **kwargs: Any) -> Any:
        ...

    def refresh_account_session(self, account: object) -> object:
        ...

    def refresh_vehicle_gateway_session(self, account: object, session: object) -> object:
        ...

    def refresh_vehicle_gateway_sessions(self, account: object, sessions: Mapping[str, object]) -> object:
        ...

    def vehicle_auth(self, *, account: object, enterprise_code: str) -> Any:
        ...

    def fetch_management_list(self, account: object, session: object) -> Any:
        ...

    def fetch_management_query(self, vehicle_id: str, account: object, session: object) -> Any:
        ...

    def read_asset_state(self, payload: Mapping[str, Any]) -> Mapping[str, Any] | None:
        ...

    def write_asset_state(self, payload: dict[str, Any], state: Mapping[str, Any]) -> None:
        ...

    def create_account_session(self, credentials: Mapping[str, Any], user_id: str, identity: Mapping[str, Any]) -> object:
        ...

    def load_account_session(self, state: Mapping[str, Any]) -> object:
        ...

    def serialize_account_session(self, account: object) -> dict[str, Any]:
        ...

    def clear_session_context(self, account: object) -> object:
        ...
