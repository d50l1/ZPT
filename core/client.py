from __future__ import annotations

from dataclasses import dataclass
import re
import threading
from typing import Any, Optional

import requests

from core.compatibility import APICompatibility

API_ACCESS_DISABLED_HINT = (
    "If the server runs Zabbix 8.0+, this may be the new API default: "
    "access is disabled for all user roles until granted (ZBXNEXT-10469). "
    "Enable 'Access to API' for the user's role: "
    "Users -> User roles -> Permissions."
)

class ZabbixAPIError(RuntimeError):
    """Error returned by the Zabbix JSON-RPC API."""

    def __init__(self, error: Any, method: Optional[str] = None):
        self.error = error
        self.method = method

        if isinstance(error, dict):
            code = error.get("code")
            message = error.get("message", "Zabbix API error")
            data = error.get("data")

            details = f"{message}"
            if code is not None:
                details = f"[{code}] {details}"
            if data:
                details = f"{details}: {data}"
        else:
            details = str(error)

        if method:
            details = f"{method}: {details}"

        super().__init__(details)

@dataclass(frozen=True)
class APIVersion:
    raw: str
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, value: str) -> "APIVersion":
        raw = str(value).strip()
        parts: list[int] = []
        for chunk in raw.split("."):
            # Only leading digits belong to the numeric component. Thus
            # 7.0.0alpha1 remains 7.0.0 instead of being parsed as 7.0.1.
            match = re.match(r"^(\d+)", chunk)
            if match is None:
                break
            parts.append(int(match.group(1)))
            if len(parts) == 3:
                break

        if not parts:
            raise ValueError(f"Invalid Zabbix API version: {value!r}")

        while len(parts) < 3:
            parts.append(0)

        return cls(raw=raw, major=parts[0], minor=parts[1], patch=parts[2])

    def at_least(self, major: int, minor: int = 0) -> bool:
        return (self.major, self.minor) >= (major, minor)

class ZabbixClient:
    """
    Version-aware Zabbix JSON-RPC client.

    Compatibility rules:

    * Zabbix < 5.4: ``user.login`` uses the ``user`` parameter.
    * Zabbix >= 5.4: ``user.login`` uses the ``username`` parameter.
    * Zabbix < 6.4: authenticated requests use the top-level JSON-RPC
      ``auth`` property.
    * Zabbix >= 6.4: authenticated requests use
      ``Authorization: Bearer <token>``.

    A single automatic transport fallback is performed for installations
    where a reverse proxy does not forward the Authorization header, or
    where a newer frontend rejects the legacy ``auth`` property.
    """

    LOGIN_USERNAME_VERSION = (5, 4)
    BEARER_AUTH_VERSION = (6, 4)

    def __init__(
        self,
        url: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
        token: Optional[str] = None,
        timeout: float = 20,
        verify: Any = True,
    ):
        self.url = self._normalize_api_url(url)
        self.username = username
        self.password = password
        self.token = token
        self.timeout = timeout
        self.verify = self._validate_verify(verify)

        self.request_id = 0
        self._request_lock = threading.Lock()
        self.api_version: Optional[APIVersion] = None
        self.compatibility: Optional[APICompatibility] = None
        self.auth_transport: Optional[str] = None
        self.token_source: Optional[str] = "api-token" if token else None
        self._session_token_created = False

        self.http = requests.Session()
        # Session-level setting: applies to every request and to redirect
        # hops; per-request ``verify`` below keeps the same behaviour.
        self.http.verify = self.verify

    @staticmethod
    def _validate_verify(verify: Any) -> bool:
        """Certificate verification is on or off; no CA-bundle overrides."""
        return bool(verify)
    @staticmethod
    def _normalize_api_url(url: str) -> str:
        if not url or not str(url).strip():
            raise ValueError("Zabbix URL is empty")

        normalized = str(url).strip().rstrip("/")
        if "://" not in normalized:
            raise ValueError(
                "Zabbix URL must include a scheme, for example "
                f"https://{normalized or 'zabbix.example'}/zabbix"
            )

        if normalized.endswith("/api_jsonrpc.php"):
            return normalized

        return normalized + "/api_jsonrpc.php"
    @property
    def version(self) -> Optional[str]:
        return self.api_version.raw if self.api_version else None

    @property
    def api_version_tuple(self):
        if self.api_version is None:
            return None
        return (
            self.api_version.major,
            self.api_version.minor,
            self.api_version.patch,
        )

    @property
    def max_item_key_length(self) -> int:
        if self.compatibility is None:
            if self.api_version is None:
                raise RuntimeError("Zabbix API version has not been detected")
            self.compatibility = APICompatibility.from_version(self.api_version)
        return self.compatibility.max_item_key_length

    @property
    def supports_agent_item_timeout(self) -> bool:
        if self.compatibility is None:
            if self.api_version is None:
                raise RuntimeError("Zabbix API version has not been detected")
            self.compatibility = APICompatibility.from_version(self.api_version)
        return self.compatibility.supports_agent_item_timeout

    def compatibility_summary(self) -> str:
        if self.compatibility is None:
            if self.api_version is None:
                raise RuntimeError("Zabbix API version has not been detected")
            self.compatibility = APICompatibility.from_version(self.api_version)
        return self.compatibility.summary()
    def detect_api_version(self) -> str:
        """Retrieve the Zabbix API version without authentication."""
        result = self._request(
            "apiinfo.version",
            [],
            authenticated=False,
            allow_auth_fallback=False,
        )

        if not isinstance(result, str) or not result.strip():
            raise RuntimeError(
                f"apiinfo.version returned an invalid value: {result!r}"
            )

        self.api_version = APIVersion.parse(result)
        self.compatibility = APICompatibility.from_version(self.api_version)
        self.auth_transport = self._preferred_auth_transport()
        return self.api_version.raw

    # Compatibility alias.
    apiinfo_version = detect_api_version
    def _preferred_auth_transport(self) -> str:
        if self.api_version and self.api_version.at_least(
            *self.BEARER_AUTH_VERSION
        ):
            return "bearer"

        return "jsonrpc-auth"
    def _preferred_login_parameter(self) -> str:
        if self.api_version and self.api_version.at_least(
            *self.LOGIN_USERNAME_VERSION
        ):
            return "username"

        return "user"
    def authenticate(self) -> str:
        """Configure API-token auth or log in with user/password."""
        if self.api_version is None:
            self.detect_api_version()

        if self.token:
            self.token_source = self.token_source or "api-token"
            self.auth_transport = self._preferred_auth_transport()
            return self.token

        return self.login()
    def login(self) -> str:
        if self.api_version is None:
            self.detect_api_version()

        if not self.username:
            raise ValueError("Zabbix username is not configured")
        if self.password is None:
            raise ValueError("Zabbix password is not configured")

        preferred = self._preferred_login_parameter()
        alternative = "user" if preferred == "username" else "username"

        result = self._login_with_parameter(preferred)
        if isinstance(result, ZabbixAPIError):
            if self._is_unknown_login_parameter(result, preferred):
                result = self._login_with_parameter(alternative)
            else:
                raise result

        if isinstance(result, ZabbixAPIError):
            raise result

        if isinstance(result, dict):
            token = result.get("sessionid")
        else:
            token = result

        if not isinstance(token, str) or not token:
            raise RuntimeError(
                f"user.login returned an invalid authentication token: {result!r}"
            )

        self.token = token
        self.token_source = "session"
        self._session_token_created = True
        self.auth_transport = self._preferred_auth_transport()
        return token
    def _login_with_parameter(self, parameter: str):
        try:
            return self._request(
                "user.login",
                {
                    parameter: self.username,
                    "password": self.password,
                },
                authenticated=False,
                allow_auth_fallback=False,
            )
        except ZabbixAPIError as error:
            return error
    @staticmethod
    def _is_unknown_login_parameter(
        error: ZabbixAPIError,
        parameter: str,
    ) -> bool:
        text = str(error).lower()
        return (
            "unexpected parameter" in text
            and f'"{parameter.lower()}"' in text
        )
    def validate_authentication(self) -> bool:
        """
        Validate credentials with the same method required by the shell.

        ``host.get`` returning an empty list is still a successful
        authentication result.
        """
        self.call(
            "host.get",
            {
                "output": ["hostid"],
                "limit": 1,
            },
        )
        return True
    def logout(self):
        """Invalidate only session tokens created by ``user.login``."""
        if not self.token or not self._session_token_created:
            return None

        try:
            return self._request(
                "user.logout",
                [],
                authenticated=True,
            )
        finally:
            self.token = None
            self._session_token_created = False
            self.token_source = None
    def _request(
        self,
        method: str,
        params: Any = None,
        authenticated: Optional[bool] = None,
        allow_auth_fallback: bool = True,
    ):
        if authenticated is None:
            authenticated = method not in {
                "apiinfo.version",
                "user.login",
            }

        if authenticated and not self.token:
            raise RuntimeError(
                f"Authentication is required for API method {method}"
            )

        transport = (
            self.auth_transport
            if authenticated
            else None
        )
        if authenticated and transport is None:
            transport = self._preferred_auth_transport()

        try:
            return self._send_request(
                method=method,
                params=params,
                authenticated=authenticated,
                transport=transport,
            )
        except ZabbixAPIError as error:
            if not (
                authenticated
                and allow_auth_fallback
                and self.token
                and self._should_retry_auth(error, transport)
            ):
                raise

            alternate = (
                "jsonrpc-auth"
                if transport == "bearer"
                else "bearer"
            )

            try:
                result = self._send_request(
                    method=method,
                    params=params,
                    authenticated=True,
                    transport=alternate,
                )
            except ZabbixAPIError as alternate_error:
                # Preserve the useful original error when a modern API
                # rejects the legacy auth property during a fallback.
                if (
                    transport == "bearer"
                    and "unexpected parameter" in str(alternate_error).lower()
                    and '"auth"' in str(alternate_error).lower()
                ):
                    raise error
                raise

            self.auth_transport = alternate
            return result
    def _send_request(
        self,
        method: str,
        params: Any,
        authenticated: bool,
        transport: Optional[str],
    ):
        with self._request_lock:
            self.request_id += 1
            request_id = self.request_id

        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": {} if params is None else params,
            "id": request_id,
        }

        headers = {
            "Content-Type": "application/json-rpc",
            "Accept": "application/json",
        }

        if authenticated:
            if transport == "bearer":
                headers["Authorization"] = f"Bearer {self.token}"
            elif transport == "jsonrpc-auth":
                payload["auth"] = self.token
            else:
                raise RuntimeError(
                    f"Unsupported authentication transport: {transport!r}"
                )

        response = self.http.post(
            self.url,
            json=payload,
            headers=headers,
            timeout=self.timeout,
            verify=self.verify,
        )
        if response.status_code in (401, 403):
            # The Zabbix 8.0+ default (API access off per role) surfaces as
            # an HTTP denial before any JSON-RPC payload is parsed.
            raise RuntimeError(
                f"Zabbix API returned HTTP {response.status_code} "
                f"for {method}. {API_ACCESS_DISABLED_HINT}"
            )
        response.raise_for_status()

        try:
            data = response.json()
        except ValueError as error:
            preview = response.text[:300].replace("\n", " ")
            raise RuntimeError(
                "Zabbix API returned a non-JSON response: "
                f"HTTP {response.status_code}; {preview!r}"
            ) from error

        if "error" in data:
            raise ZabbixAPIError(data["error"], method=method)

        if "result" not in data:
            raise RuntimeError(
                f"Zabbix API response has no result field: {data!r}"
            )

        return data["result"]
    @staticmethod
    def _should_retry_auth(
        error: ZabbixAPIError,
        transport: Optional[str],
    ) -> bool:
        text = str(error).lower()

        if transport == "jsonrpc-auth":
            return (
                "unexpected parameter" in text
                and '"auth"' in text
            )

        if transport == "bearer":
            return any(
                marker in text
                for marker in (
                    "not authorized",
                    "not authorised",
                    "re-login",
                    "session terminated",
                )
            )

        return False
    def clone(self) -> "ZabbixClient":
        """Create a worker-safe client with an independent HTTP session."""
        clone = type(self)(
            url=self.url,
            username=self.username,
            password=self.password,
            token=self.token,
            timeout=self.timeout,
            verify=self.verify,
        )
        clone.api_version = self.api_version
        clone.compatibility = self.compatibility
        clone.auth_transport = self.auth_transport
        clone.token_source = self.token_source
        # A clone borrows the token and must never invalidate the parent
        # user.login session when a worker is closed.
        clone._session_token_created = False
        return clone

    def close(self) -> None:
        self.http.close()

    def __enter__(self) -> "ZabbixClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()
    def auth_summary(self) -> str:
        source = (
            "API token"
            if self.token_source == "api-token"
            else "user.login session"
        )
        transport = {
            "bearer": "Authorization: Bearer",
            "jsonrpc-auth": "JSON-RPC auth property",
        }.get(self.auth_transport, str(self.auth_transport))

        return f"{source}; {transport}"
    def call(self, method, params=None):
        return self._request(method, params, authenticated=True)

    def host_get(self, params=None):
        return self.call("host.get", params)

    def item_get(self, params=None):
        return self.call("item.get", params)

    def trigger_get(self, params=None):
        return self.call("trigger.get", params)
