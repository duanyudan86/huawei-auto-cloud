"""Provider entry-point registry; provider logic stays in its own package."""

from __future__ import annotations

from .base import ProviderRuntime
from .huawei_omp.runtime import HuaweiOmpProvider
from .qiankun.runtime import QiankunProvider

PROVIDER_IDS = ("huawei_omp", "qiankun")


def create_provider(provider_id: str) -> ProviderRuntime:
    if provider_id == "qiankun":
        return QiankunProvider()
    if provider_id != "huawei_omp":
        raise ValueError(f"unknown account provider: {provider_id}")
    return HuaweiOmpProvider()
