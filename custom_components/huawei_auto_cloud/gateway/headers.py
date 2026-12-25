"""Declarative IVCS gateway header profiles."""

from __future__ import annotations

from dataclasses import dataclass

from ..const import DEFAULT_USER_AGENT, DEFAULT_VEHICLE_GATEWAY_CLIENT_VERSION


@dataclass(frozen=True)
class HeaderProfile:
    app_id: str
    client_version: str
    user_agent: str


HUAWEI_IVCS_HEADER_PROFILE = HeaderProfile(
    app_id="0",
    client_version=DEFAULT_VEHICLE_GATEWAY_CLIENT_VERSION,
    user_agent=DEFAULT_USER_AGENT,
)

QIANKUN_IVCS_HEADER_PROFILE = HeaderProfile(
    app_id="21",
    client_version="HUAWEI_IVCS_APP_2.5.300",
    user_agent="IASAPP/2.5.300 (iPhone; iOS 15.8.8; Scale/2.00)",
)
