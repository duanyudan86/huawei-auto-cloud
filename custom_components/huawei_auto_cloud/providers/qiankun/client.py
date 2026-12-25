"""乾崑 account, app and SGMW IVCS HTTP client."""

from __future__ import annotations

from datetime import datetime
import json
import ssl
import uuid
from typing import Any, Callable, Mapping
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPSHandler, HTTPRedirectHandler, Request, build_opener

from ..base import ProviderApiError, ProviderAuthError

JSON = dict[str, Any]
Transport = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, dict[str, str], bytes]]

ACCOUNT_ORIGIN = "https://api.account.icvcs.com"
QIANKUN_ORIGIN = "https://qiankun-app.icvcs.com"
SGMW_ORIGIN = "https://api-app.sgmw.icvcs.com"

CLIENT_42_ID = 42
CLIENT_42_SECRET = "KZ3TtKs0xbC5tLwRDq3iFhD0euqG77jW"
CLIENT_42_SCOPES = (
    "viam_va_nologin_management",
    "viam_ua_nologin_management",
    "viam_ua_auth_token",
)
CLIENT_7_ID = 7
CLIENT_7_SECRET = "DFbaqxKGoKGevFmn2Z55JnGS5PaShYs7"
CLIENT_7_SCOPES = (
    "viam_va_nologin_management",
    "viam_auth_token",
    "viam_va_base_query",
    "vcbs_push_send",
    "cmp_query",
)
CLIENT_21_ID = 21
CLIENT_21_SECRET = "AMVmzCPoMMVfGPknMAng4yZTpfE7oYkh"
CLIENT_21_SCOPES = (
    "viam_va_nologin_management",
    "viam_auth_token",
    "viam_va_base_query",
    "vcbs_push_send",
    "viam_auth_social",
)

ACCOUNT_CLIENT_VERSION = "IAS_IVCS_APP_2.5.300"
CLIENT_VERSION = "2.0.5.300"
SGMW_CLIENT_VERSION = "HUAWEI_IVCS_APP_2.5.300"
USER_AGENT = "IASAPP/2.5.300 (iPhone; iOS 15.8.8; Scale/2.00)"


class QiankunApiError(ProviderApiError):
    """乾崑/SGMW returned a non-success HTTP response."""

    def __init__(self, status: int, response: Any, *, response_headers: Mapping[str, str] | None = None) -> None:
        super().__init__(f"Qiankun request failed with HTTP {status}")
        self.status = status
        self.response = _safe_error_response(response)
        self.response_headers = dict(response_headers or {})


class QiankunAuthError(ProviderAuthError):
    """乾崑 rejected user credentials or SMS verification code."""

    def __init__(self, status: int, response: Any, *, response_headers: Mapping[str, str] | None = None) -> None:
        super().__init__(f"Qiankun authentication rejected with HTTP {status}")
        self.status = status
        self.response = _safe_error_response(response)
        self.response_headers = dict(response_headers or {})


class QiankunClient:
    """Keep all provider-specific request shapes inside the Qiankun package."""

    def __init__(self, *, timeout: float = 20.0, transport: Transport | None = None) -> None:
        self.timeout = timeout
        self._transport = transport or _urllib_transport
        self._cookies_by_host: dict[str, dict[str, str]] = {}

    @property
    def cookies(self) -> dict[str, Any]:
        return {host: dict(jar) for host, jar in self._cookies_by_host.items()}

    def set_cookies(self, cookies: Mapping[str, Any]) -> None:
        self._cookies_by_host = {}
        account_host = urlsplit(ACCOUNT_ORIGIN).netloc
        for key, value in cookies.items():
            if isinstance(value, Mapping):
                jar = {str(k): str(v) for k, v in value.items() if k and v}
                if jar:
                    self._cookies_by_host[str(key)] = jar
            elif key and value:
                self._cookies_by_host.setdefault(account_host, {})[str(key)] = str(value)

    def app_token(self, origin: str, client_id: int, client_secret: str, scopes: tuple[str, ...], device_id: str) -> dict[str, Any]:
        if origin == QIANKUN_ORIGIN:
            headers = self._qiankun_headers(device_id, "")
        elif origin == SGMW_ORIGIN:
            headers = self._sgmw_headers(device_id, "")
        else:
            headers = self._account_headers(device_id, "", app_id=str(client_id))
        response = self._post(
            origin,
            "/viam/v1/auth/apptoken",
            headers,
            {"clientId": client_id, "clientSecret": client_secret, "grantType": "client_credentials", "scopes": list(scopes)},
        )
        if not isinstance(response, dict) or not isinstance(response.get("accessToken"), str):
            raise QiankunApiError(502, response)
        return response

    def account_password_login(self, phone: str, password: str, device: Mapping[str, Any], app_token: str) -> tuple[int, Any]:
        status, _response_headers, response = self._raw(
            "POST",
            f"{ACCOUNT_ORIGIN}/viam/v3/auth/unified-account/login",
            self._account_headers(str(device["id"]), app_token),
            {
                "device": dict(device),
                "method": "password",
                "passwordCredential": {
                    "countryCode": "+86", "identity": phone, "password": password,
                    "signAlgo": "SHA256-RSAPSS", "signature": "", "type": "phone",
                },
            },
        )
        return status, response

    def request_sms(self, phone: str, device_id: str, app_token: str) -> Any:
        return self._post(
            ACCOUNT_ORIGIN,
            "/viam/v2/auth/unified-account/verifycode",
            self._account_headers(device_id, app_token),
            {"captchaToken": "", "countryCode": "+86", "method": "none", "msgType": "sms", "operType": 3, "phone": phone},
        )

    def account_sms_login(self, phone: str, sms_code: str, device: Mapping[str, Any], app_token: str) -> dict[str, Any]:
        status, response_headers, response = self._raw(
            "POST",
            f"{ACCOUNT_ORIGIN}/viam/v3/auth/unified-account/login",
            self._account_headers(str(device["id"]), app_token),
            {
                "device": dict(device),
                "method": "verifycode",
                "verifyCodeCredential": {
                    "countryCode": "+86", "phone": phone, "signAlgo": "SHA256-RSAPSS", "signature": "", "verifyCode": sms_code,
                },
            },
        )
        if status in {400, 401, 403}:
            raise QiankunAuthError(status, response, response_headers=response_headers)
        if status >= 300 or not isinstance(response, dict):
            raise QiankunApiError(status, response, response_headers=response_headers)
        return response

    def unified_account_base(self, device_id: str, account_token: str) -> Any:
        return self._get(ACCOUNT_ORIGIN, "/viam/v2/unified-account/base", self._account_headers(device_id, account_token))

    def privacy_query(self, device_id: str, account_app_token: str, agreement_type: int, app_id: str) -> Any:
        return self._post(
            ACCOUNT_ORIGIN,
            "/vcam/v1/accounts/privacy/query/app",
            self._account_headers(device_id, account_app_token),
            {
                "accountId": None, "agreementType": agreement_type, "appId": app_id,
                "appVersion": CLIENT_VERSION, "country": "CN", "language": "zh_CN",
                "serviceId": None, "serviceType": 0,
            },
        )

    def privacy_sign(self, device_id: str, account_token: str, privacy: Mapping[str, Any]) -> Any:
        privacy_id = privacy.get("privacyId")
        service_ids = privacy.get("serviceIdList")
        if not isinstance(privacy_id, str) or not isinstance(service_ids, list):
            return None
        return self._post(
            ACCOUNT_ORIGIN,
            "/vcam/v2/accounts/privacy/sign",
            self._account_headers(device_id, account_token),
            {
                "appVersion": CLIENT_VERSION, "deviceId": device_id, "language": "zh_CN", "privacyId": privacy_id,
                "signList": [{"result": False, "serviceId": str(service_id)} for service_id in service_ids],
            },
        )

    def oauth_code(self, device_id: str, account_token: str, client_id: str) -> str:
        query = urlencode({
            "response_type": "code", "client_id": client_id,
            "scopes": "viam_oauth2_account_query,viam_ua_oauth2_identity", "state": "ivcsisa",
        })
        response = self._get(ACCOUNT_ORIGIN, f"/viam/v1/oauth2/authorize?{query}", self._account_headers(device_id, account_token))
        if not isinstance(response, dict) or not isinstance(response.get("code"), str) or not response["code"]:
            raise QiankunApiError(502, response)
        return response["code"]

    def qiankun_login(self, device: Mapping[str, Any], app_token: str, oauth_code: str) -> dict[str, Any]:
        response = self._post(
            QIANKUN_ORIGIN,
            "/viam/v1/auth/login",
            self._qiankun_headers(str(device["id"]), app_token),
            {
                "device": dict(device), "method": "thirdpartytoken",
                "thirdPartyTokenCredential": {"appserverId": "", "platform": "qiankun", "userToken": oauth_code},
            },
        )
        if not isinstance(response, dict):
            raise QiankunApiError(502, response)
        return response

    def sgmw_login(self, device: Mapping[str, Any], app_token: str, oauth_code: str) -> dict[str, Any]:
        response = self._post(
            SGMW_ORIGIN,
            "/vcam/v1/auth/accounts/login",
            self._sgmw_headers(str(device["id"]), app_token),
            {
                "authCodeCredential": {"appId": "50", "code": oauth_code, "type": "qiankun"},
                "device": dict(device), "method": "authorizationcode",
            },
        )
        if not isinstance(response, dict):
            raise QiankunApiError(502, response)
        return response

    def refresh_account_token(self, device_id: str, account_id: str, refresh_token: str, app_token: str) -> dict[str, Any]:
        return self._post(
            ACCOUNT_ORIGIN,
            "/viam/v2/auth/unified-account/token",
            self._account_headers(device_id, app_token),
            {"grantType": "refresh_token", "accountId": account_id, "refreshToken": refresh_token},
        )

    def refresh_app_token(self, origin: str, device_id: str, refresh_token: str, app_token: str) -> dict[str, Any]:
        headers = self._qiankun_headers(device_id, app_token) if origin == QIANKUN_ORIGIN else self._sgmw_headers(device_id, app_token)
        return self._post(origin, "/viam/v1/auth/token", headers, {"grantType": "refresh_token", "refreshToken": refresh_token})

    def _get(self, origin: str, path: str, headers: dict[str, str]) -> Any:
        return self._request("GET", f"{origin}{path}", headers, None)

    def _post(self, origin: str, path: str, headers: dict[str, str], payload: JSON) -> Any:
        return self._request("POST", f"{origin}{path}", headers, json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _request(self, method: str, url: str, headers: dict[str, str], body: bytes | None) -> Any:
        payload = json.loads(body.decode("utf-8")) if body else None
        status, response_headers, response = self._raw(method, url, headers, payload)
        if status >= 300:
            raise QiankunApiError(status, response, response_headers=response_headers)
        return response

    def _raw(self, method: str, url: str, headers: dict[str, str], payload: Any) -> tuple[int, dict[str, str], Any]:
        _validate_origin(url)
        host = urlsplit(url).netloc
        body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request_headers = dict(headers)
        host_cookies = self._cookies_by_host.get(host)
        if host_cookies:
            request_headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in host_cookies.items())
        status, response_headers, response_body = self._transport(method, url, request_headers, body, self.timeout)
        self._capture_cookies(host, response_headers)
        if not response_body:
            return status, response_headers, None
        try:
            return status, response_headers, json.loads(response_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, response_headers, response_body.decode("utf-8", errors="replace")

    def _capture_cookies(self, host: str, headers: Mapping[str, str]) -> None:
        jar = self._cookies_by_host.setdefault(host, {})
        for key, value in headers.items():
            if key.lower() != "set-cookie":
                continue
            for item in value.splitlines():
                name, _, cookie_value = item.partition("=")
                if name and cookie_value:
                    jar[name.strip()] = cookie_value.split(";", 1)[0]

    @staticmethod
    def _account_headers(device_id: str, authorization: str, *, app_id: str = "42") -> dict[str, str]:
        return {
            "Content-Type": "application/json", "X-App-Id": app_id, "X-Client-Model": "iPhone",
            "X-Client-Language": "zh-Hans", "X-Client-Version": ACCOUNT_CLIENT_VERSION,
            "Authorization": authorization, "X-Nonce": str(uuid.uuid4()).upper(),
            "Accept-Language": "zh-Hans-CN;q=1", "X-Client-Type": "2", "X-Created": _created(),
            "User-Agent": USER_AGENT, "X-Device-Id": device_id, "Us-Client-Version": CLIENT_VERSION,
        }

    @staticmethod
    def _qiankun_headers(device_id: str, authorization: str) -> dict[str, str]:
        return {
            "X-Client-Version": CLIENT_VERSION, "Content-Type": "application/json", "X-Client-Model": "iPhone",
            "X-Created": _created(), "Us-Client-Version": CLIENT_VERSION, "X-Client-Type": "2",
            "X-Device-Id": device_id, "X-Client-Language": "zh-Hans", "Accept-Language": "zh-Hans-CN;q=1.0",
            "X-Nonce": str(uuid.uuid4()).upper(), "Authorization": authorization,
        }

    @staticmethod
    def _sgmw_headers(device_id: str, authorization: str) -> dict[str, str]:
        return {
            "Content-Type": "application/json", "X-App-Id": "21", "X-Client-Model": "iPhone",
            "X-Client-Language": "zh-Hans", "X-Client-Version": SGMW_CLIENT_VERSION,
            "Authorization": authorization, "X-Nonce": str(uuid.uuid4()).upper(),
            "Accept-Language": "zh-Hans-CN;q=1", "X-Client-Type": "2", "X-Created": _created(),
            "User-Agent": USER_AGENT, "X-Device-Id": device_id,
        }


def _created() -> str:
    return datetime.now().astimezone().strftime("%Y%m%d%H%M%S%f")[:-3]


def _validate_origin(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc not in {
        urlsplit(ACCOUNT_ORIGIN).netloc, urlsplit(QIANKUN_ORIGIN).netloc, urlsplit(SGMW_ORIGIN).netloc,
    }:
        raise ValueError("Qiankun request escaped its fixed HTTPS origin")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> tuple[int, dict[str, str], bytes]:
    request = Request(url, data=body, headers=headers, method=method)
    try:
        with build_opener(_NoRedirect, HTTPSHandler(context=ssl._create_unverified_context())).open(request, timeout=timeout) as response:
            return response.status, dict(response.headers.items()), response.read()
    except HTTPError as error:
        return error.code, dict(error.headers.items()), error.read()


def _safe_error_response(response: Any) -> Any:
    if not isinstance(response, Mapping):
        return None
    return {key: response[key] for key in ("code", "message", "msg", "resultCode") if key in response}
