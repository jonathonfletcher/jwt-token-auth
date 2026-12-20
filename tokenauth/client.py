import base64
import contextlib
import dataclasses
import datetime
import hmac
import http
import http.client
import ipaddress
import json
import logging
import secrets
import typing
import urllib.error
import urllib.parse
import urllib.request

import paramiko.agent
import paramiko.message

from .common import (
    IAT_LEEWAY,
    AccessClaims,
    ECKey,
    JWTHelper,
    TokenAuthConfig,
    TokenPKCE,
    TokenSignatureError,
)

WELL_KNOWN_ENDPOINT: typing.Final = urllib.parse.urlparse("http://127.0.0.1:5055/.well-known/tokenauth.json")


class SSHSigningKey(typing.Protocol):
    """What the client needs from an ssh key: paramiko's AgentKey or an in-memory PKey.

    An AgentKey returns the signature as bytes, a PKey as a Message (typeshed types both as Message)."""

    @property
    def fingerprint(self) -> str: ...

    def sign_ssh_data(self, data: bytes, /) -> bytes | paramiko.message.Message: ...


class Token:
    access_token_str: str
    jwk: JWTHelper
    claims: AccessClaims | None

    def __init__(self, access_token_str: str, jwk: JWTHelper, /) -> None:
        self.access_token_str = access_token_str
        self.jwk = jwk
        self.claims = AccessClaims.from_payload(self.jwk.verify(self.access_token_str))

    @property
    def iat(self) -> datetime.datetime | None:
        return self.claims.issued_at if self.claims else None

    @property
    def exp(self) -> datetime.datetime | None:
        return self.claims.expires_at if self.claims else None

    @property
    def ipn(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        return self.claims.network if self.claims else None

    @property
    def valid(self) -> bool:
        return self.valid_for(datetime.timedelta(0))

    def valid_for(self, margin: datetime.timedelta, /) -> bool:
        """Valid now and still valid after margin (iat may be up to IAT_LEEWAY ahead of the local clock)."""
        if self.claims is None or not self.access_token_str:
            return False

        now = datetime.datetime.now(tz=datetime.UTC).replace(microsecond=0)
        return self.claims.issued_at <= now + IAT_LEEWAY and self.claims.expires_at > now + margin

    def __str__(self) -> str:
        """The raw token, for the Authorization header."""
        return self.access_token_str

    def __repr__(self) -> str:
        """Redacted: repr ends up in tracebacks and logs, and the raw token is a bearer credential."""
        exp: typing.Final = self.exp.isoformat() if self.exp else None
        return f"{type(self).__name__}(exp={exp}, ipn={self.ipn}, valid={self.valid})"


@dataclasses.dataclass(frozen=True)
class TokenHTTPResult:
    status: int
    data: object


class TokenTransport(typing.Protocol):
    def get(
        self, url: str | urllib.parse.ParseResult, /, headers: dict[str, str] | None = None
    ) -> TokenHTTPResult: ...

    def post(
        self, url: str | urllib.parse.ParseResult, data: dict[str, typing.Any], /
    ) -> TokenHTTPResult: ...


class TokenHTTPHelper:
    timeout_expiry: datetime.datetime
    timeout: float
    logger: logging.Logger

    def __init__(self, /, timeout: float = 120, logger: logging.Logger | None = None) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.timeout_expiry = datetime.datetime.now(tz=datetime.UTC) - datetime.timedelta(seconds=1)
        self.timeout = timeout

    def _request(
        self,
        url: str | urllib.parse.ParseResult,
        method: str,
        headers: dict[str, str],
        data: bytes | None = None,
    ) -> TokenHTTPResult:
        if isinstance(url, urllib.parse.ParseResult):
            url = url.geturl()

        result_status: int = http.HTTPStatus.BAD_GATEWAY
        result_data: object = None

        now = datetime.datetime.now(tz=datetime.UTC)
        if now > self.timeout_expiry:
            try:
                req: typing.Final = urllib.request.Request(url, headers=headers, method=method, data=data)
                with urllib.request.urlopen(req, timeout=self.timeout) as res:
                    if isinstance(res, http.client.HTTPResponse) and res.status in [
                        http.HTTPStatus.OK,
                        http.HTTPStatus.NO_CONTENT,
                    ]:
                        content: object = ""
                        if res.status in [http.HTTPStatus.OK]:
                            text = res.read().decode()
                            content = text
                            content_type = res.getheader("Content-Type", "")
                            if any(
                                [
                                    content_type.find("application/json") >= 0,
                                    content_type.find("text/plain") >= 0,
                                ]
                            ):
                                with contextlib.suppress(json.decoder.JSONDecodeError):
                                    content = json.loads(text)
                        result_status = res.status
                        result_data = content
            except urllib.error.HTTPError as ex:
                result_status = ex.code
                if ex.code not in [http.HTTPStatus.NOT_FOUND]:
                    self.logger.error(f"{type(self).__name__}._request: {ex=}")
            except OSError, http.client.HTTPException:
                # URLError (connect failures) is an OSError; a timeout or a dropped connection while
                # waiting for or reading the response reaches here unwrapped (TimeoutError,
                # RemoteDisconnected, IncompleteRead).
                result_status = http.HTTPStatus.REQUEST_TIMEOUT
                self.timeout_expiry = now + datetime.timedelta(seconds=1)

        return TokenHTTPResult(result_status, result_data)

    def get(
        self, url: str | urllib.parse.ParseResult, /, headers: dict[str, str] | None = None
    ) -> TokenHTTPResult:
        headers = headers or {}
        return self._request(url, "GET", headers=headers)

    def post(self, url: str | urllib.parse.ParseResult, data: dict[str, typing.Any], /) -> TokenHTTPResult:
        return self._request(
            url, "POST", {"Content-Type": "application/json"}, data=json.dumps(data).encode()
        )


class TokenClient:
    logger: logging.Logger
    client_id: str | None
    transport: TokenTransport
    private_key: SSHSigningKey | None
    jwks: list[JWTHelper]
    token_endpoint: urllib.parse.ParseResult
    jwks_endpoint: urllib.parse.ParseResult
    verify_endpoint: urllib.parse.ParseResult
    renew_before: datetime.timedelta

    _access_token: Token | None
    _agent: paramiko.agent.Agent | None

    def __init__(
        self,
        /,
        logger: logging.Logger | None = None,
        discovery_url: urllib.parse.ParseResult = WELL_KNOWN_ENDPOINT,
        renew_before: datetime.timedelta = datetime.timedelta(seconds=30),
        *,
        transport: TokenTransport | None = None,
    ) -> None:
        self.logger = logger or logging.getLogger(__name__)
        self.renew_before = renew_before

        self.client_id = None
        self.transport = transport or TokenHTTPHelper()
        self.private_key = None

        config = self._discover(discovery_url)
        self.token_endpoint = discovery_url._replace(path=config.nonce_endpoint, query="")
        self.jwks_endpoint = discovery_url._replace(path=config.jwks_endpoint, query="")
        self.verify_endpoint = discovery_url._replace(path=config.verify_endpoint, query="")
        self.jwks = self._get_jwks(self.jwks_endpoint)

        self._access_token = None
        self._agent = None

    def _discover(self, discovery_url: urllib.parse.ParseResult, /) -> TokenAuthConfig:
        response = self.transport.get(discovery_url)
        config = TokenAuthConfig.from_dict(response.data) if response.status in [http.HTTPStatus.OK] else None
        if config is None:
            raise RuntimeError(f"tokenauth discovery failed at {discovery_url.geturl()}")
        return config

    def use(self, fingerprint: str, /) -> bool:
        """Sign with the ssh-agent key that has this fingerprint. The agent connection stays open while
        the key is in use (an AgentKey signs through it) and is closed on a miss, on the next use() and
        on close()."""
        self.close()

        agent: typing.Final = paramiko.agent.Agent()
        agent_key: typing.Final = next(
            (key for key in agent.get_keys() if key.fingerprint == fingerprint), None
        )
        if agent_key is None:
            agent.close()
            return False

        self._agent = agent
        self.private_key = agent_key
        self.client_id = base64.urlsafe_b64encode(agent_key.fingerprint.encode()).decode()
        return True

    def close(self) -> None:
        """Forget the signing key and close its ssh-agent connection."""
        if self._agent is not None:
            self._agent.close()
        self._agent = None
        self.private_key = None
        self.client_id = None

    def _get_jwks(self, endpoint: urllib.parse.ParseResult, /) -> list[JWTHelper]:
        response = self.transport.get(endpoint)
        if response.status not in [http.HTTPStatus.OK]:
            return []
        data: typing.Final = response.data
        entries: typing.Final = list(typing.cast(list[object], data)) if isinstance(data, list) else [data]
        helpers: list[JWTHelper] = []
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            try:
                key = ECKey.from_jwk(typing.cast(dict[str, object], entry))
            except (ValueError, TypeError) as ex:
                self.logger.warning(f"{type(self).__name__}: skipping JWK: {ex}")
                continue
            helpers.append(JWTHelper(self.logger, key=key))
        return helpers

    def _first_verifying(self, token: str, /) -> tuple[JWTHelper, bytes] | None:
        for helper in self.jwks:
            try:
                return helper, helper.verify(token)
            except TokenSignatureError:
                continue
        return None

    def _verifying_helper(self, token: str, /) -> tuple[JWTHelper, bytes] | None:
        """The first issuer key that verifies the token, and the verified payload.

        On a miss the issuer may have a new key (it makes one at each start without signingkey.txt):
        fetch the JWKS once more, keeping the old keys if that fetch gives none."""
        verified = self._first_verifying(token)
        if verified is not None:
            return verified
        jwks: typing.Final = self._get_jwks(self.jwks_endpoint)
        if not jwks:
            return None
        self.jwks = jwks
        return self._first_verifying(token)

    def _get_decoded_token(self, access_token: str, /) -> Token | None:
        verified = self._verifying_helper(access_token)
        if verified is None:
            return None
        return Token(access_token, verified[0])

    def _get_access_token(self, /) -> str | None:
        if self.private_key is None:
            return None

        pkce: typing.Final = TokenPKCE()
        client_state: typing.Final = secrets.token_urlsafe(32)

        nonce_request_query = {
            "response_type": "code",
            "client_id": self.client_id,
            "state": client_state,
            "code_challenge": pkce.challenge,
            "code_challenge_method": pkce.method,
        }
        nonce_response = self.transport.get(
            self.token_endpoint._replace(query=urllib.parse.urlencode(nonce_request_query))
        )
        if nonce_response.status not in [http.HTTPStatus.OK] or not isinstance(nonce_response.data, str):
            return None

        verified = self._verifying_helper(nonce_response.data)
        if verified is None:
            return None
        helper, nonce_payload = verified

        try:
            decoded_nonce_token: object = json.loads(nonce_payload)
        except ValueError:
            return None
        if not isinstance(decoded_nonce_token, dict):
            return None
        nonce_claims = typing.cast(dict[str, object], decoded_nonce_token)

        state = nonce_claims.get("state")
        if not isinstance(state, str) or not hmac.compare_digest(client_state, state):
            return None

        nonce_value = nonce_claims.get("nonce")
        if not isinstance(nonce_value, str):
            return None

        # Add the pem of the public key from the server to the nonce,
        # so the server can verify the signature against the nonce
        # it send with the server's public key appended (avoid potential mitm)
        nonce = nonce_value.encode() + helper.public_key().to_pem()

        signature = self.private_key.sign_ssh_data(nonce)
        if isinstance(signature, paramiko.message.Message):
            signature = signature.asbytes()

        nonce_post_body: typing.Final = {
            "grant_type": "authorization_code",
            "client_id": self.client_id,
            "state": client_state,
            "code": base64.urlsafe_b64encode(signature).decode(),
            "code_verifier": pkce.verifier,
        }

        post_response = self.transport.post(self.token_endpoint, nonce_post_body)
        if post_response.status in [http.HTTPStatus.OK] and isinstance(post_response.data, str):
            return post_response.data
        return None

    def verify(self, token: Token | str) -> bool:
        if token:
            post_response = self.transport.get(
                self.verify_endpoint, headers={"Authorization": f"Bearer {token!s}"}
            )
            return post_response.status in [http.HTTPStatus.OK, http.HTTPStatus.NO_CONTENT]
        return False

    @property
    def fingerprint(self) -> str | None:
        if self.private_key is not None:
            return self.private_key.fingerprint
        return None

    @property
    def access_token(self) -> Token | None:
        """The current token, fetching a new one when there is none or it expires within renew_before."""
        if self._access_token and not self._access_token.valid_for(self.renew_before):
            self._access_token = None
        if self._access_token is None:
            access_token_str = self._get_access_token()
            if access_token_str:
                self._access_token = self._get_decoded_token(access_token_str)
        return self._access_token
