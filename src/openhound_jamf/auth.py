from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from math import isfinite
from threading import Condition
from time import monotonic
from typing import TypeGuard

from dlt.common.configuration import configspec
from dlt.common.configuration.specs import CredentialsConfiguration
from dlt.sources.helpers import requests

ACCOUNT_TOKEN_PATH = "/api/v1/auth/token"
CLIENT_TOKEN_PATH = "/api/v1/oauth/token"
TOKEN_REQUEST_TIMEOUT = (5, 10)
RENEWAL_LEAD_TIME = 5.0
FAILED_RENEWAL_COOLDOWN = 5.0
AMBIGUOUS_401_COOLDOWN = 30.0


@dataclass(frozen=True)
class IssuedToken:
    value: str = field(repr=False)
    expires_at: float | None


@dataclass(frozen=True)
class TokenSnapshot(IssuedToken):
    generation: int


class TokenRenewalError(RuntimeError):
    """Token issuance failed and there is no usable token for the request."""


def _account_expiry(value: object) -> float | None:
    if not isinstance(value, str):
        return None
    try:
        expires = datetime.fromisoformat(value)
    except ValueError:
        return None
    if expires.tzinfo is None:
        return None
    return monotonic() + (expires - datetime.now(UTC)).total_seconds()


def _client_expiry(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return None
    try:
        lifetime = float(value)
    except (OverflowError, ValueError):
        return None
    if not isfinite(lifetime) or lifetime < 0:
        return None
    return monotonic() + lifetime


@configspec
class JamfCredentials(CredentialsConfiguration):
    host: str = None

    def auth(self):
        pass

    def issue_token(self) -> IssuedToken:
        raise NotImplementedError


@configspec
class JamfPasswordCredentials(JamfCredentials):
    username: str = None
    password: str = None

    @property
    def auth(self):
        return "password"

    def issue_token(self) -> IssuedToken:
        response = requests.post(
            f"{self.host.rstrip('/')}{ACCOUNT_TOKEN_PATH}",
            auth=(self.username, self.password),
            timeout=TOKEN_REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
        return IssuedToken(payload["token"], _account_expiry(payload.get("expires")))


@configspec
class JamfClientCredentials(JamfCredentials):
    client_id: str = None
    client_secret: str = None

    @property
    def auth(self):
        return "client"

    def issue_token(self) -> IssuedToken:
        response = requests.post(
            f"{self.host.rstrip('/')}{CLIENT_TOKEN_PATH}",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
            timeout=TOKEN_REQUEST_TIMEOUT,
        )
        response.raise_for_status()
        payload = response.json()
        return IssuedToken(
            payload["access_token"], _client_expiry(payload.get("expires_in"))
        )


class JamfAuth:
    """Coordinate token issuance and renewal for workers in one collection."""

    def __init__(
        self,
        credentials: JamfCredentials,
        *,
        clock: Callable[[], float] = monotonic,
    ):
        self._issue_token = credentials.issue_token
        self._clock = clock
        self._condition = Condition()
        self._token: TokenSnapshot | None = None
        self._refreshing = False
        self._refresh_at = float("inf")
        self._rejected_generation: int | None = None
        self._retry_at = float("-inf")
        self._ambiguous_retry_at = float("-inf")
        self._last_error: Exception | None = None

    def get_token(self) -> TokenSnapshot:
        """Admit a request with a usable token, renewing it if due."""
        with self._condition:
            self._condition.wait_for(lambda: not self._refreshing)
            token = self._token
            now = self._clock()
            if self._is_usable(token, now) and (
                now < self._refresh_at or now < self._retry_at
            ):
                return token
            self._begin_issuance(now)
        return self._issue(token, proactive=True)

    def refresh_after_401(
        self, rejected: TokenSnapshot, *, invalid_token: bool
    ) -> TokenSnapshot | None:
        """Replace a rejected token or reuse the token a different worker obtained."""
        with self._condition:
            if invalid_token and self._token is rejected:
                self._rejected_generation = rejected.generation
            self._condition.wait_for(lambda: not self._refreshing)
            token = self._token
            now = self._clock()
            if token is not rejected and self._is_usable(token, now):
                return token
            if token is None:
                return None
            if self._is_usable(token, now) and now < self._refresh_at:
                if now < max(self._ambiguous_retry_at, self._retry_at):
                    return None
                self._ambiguous_retry_at = now + AMBIGUOUS_401_COOLDOWN
            self._begin_issuance(now)
        return self._issue(token, proactive=False)

    def _is_usable(
        self, token: TokenSnapshot | None, now: float
    ) -> TypeGuard[TokenSnapshot]:
        return (
            token is not None
            and token.generation != self._rejected_generation
            and (token.expires_at is None or now < token.expires_at)
        )

    def _begin_issuance(self, now: float) -> None:
        if now < self._retry_at:
            raise TokenRenewalError(
                "Recent Jamf token issuance failed"
            ) from self._last_error
        self._refreshing = True

    def _issue(
        self, previous: TokenSnapshot | None, *, proactive: bool
    ) -> TokenSnapshot:
        try:
            issued = self._issue_token()
            if not isinstance(issued.value, str) or not issued.value.strip():
                raise TokenRenewalError(
                    "Jamf returned an empty or invalid bearer token"
                )
            now = self._clock()
            refresh_at = float("inf")
            if issued.expires_at is not None:
                lifetime = issued.expires_at - now
                if lifetime <= 0:
                    raise TokenRenewalError("Jamf returned an expired bearer token")
                refresh_at = issued.expires_at - min(RENEWAL_LEAD_TIME, lifetime / 2)
            generation = 1 if previous is None else previous.generation + 1
            snapshot = TokenSnapshot(issued.value, issued.expires_at, generation)
            with self._condition:
                self._token = snapshot
                self._refresh_at = refresh_at
                self._retry_at = float("-inf")
                self._last_error = None
            return snapshot
        except Exception as error:
            with self._condition:
                now = self._clock()
                self._last_error = error
                self._retry_at = now + FAILED_RENEWAL_COOLDOWN
                if proactive and self._is_usable(previous, now):
                    return previous
            raise
        finally:
            with self._condition:
                self._refreshing = False
                self._condition.notify_all()
