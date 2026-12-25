"""Huawei OMP provider-specific account state."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AccountSession:
    """Huawei OMP account credentials and OMP device context."""

    account_generation: int
    access_token: str
    refresh_token: str
    xid: str
    omp_user_id: str
    omp_device_id: str
    ivcs_device_id: str
    native_device_model: str
    session_context: str
