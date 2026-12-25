"""乾崑 provider-owned persisted session models."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Mapping


@dataclass(frozen=True)
class QiankunState:
    """All three auth layers required by a Qiankun/SGMW account."""

    account_generation: int
    access_token: str
    refresh_token: str
    account_id: str
    ivcs_device_id: str
    device_id: str
    qiankun_access_token: str
    qiankun_refresh_token: str
    vehicle_access_token: str
    vehicle_refresh_token: str
    account_app_token: str
    qiankun_app_token: str
    sgmw_app_token: str
    account_expires_at: int | float | None = None
    qiankun_expires_at: int | float | None = None
    vehicle_expires_at: int | float | None = None
    account_app_expires_at: int | float | None = None
    qiankun_app_expires_at: int | float | None = None
    sgmw_app_expires_at: int | float | None = None

    def as_storage(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_storage(cls, value: Mapping[str, Any]) -> "QiankunState":
        allowed = set(cls.__dataclass_fields__)
        return cls(**{key: item for key, item in value.items() if key in allowed})
