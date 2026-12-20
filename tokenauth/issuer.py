import base64
import collections
import dataclasses
import datetime
import http
import ipaddress
import json
import logging
import secrets
import time
import typing

import paramiko
import quart

from .common import AccessClaims, AsyncJWTHelper, TokenAuthConfig, TokenPKCE, TokenVerifier
from .sshkey import MLDSA44Ed25519Key


@dataclasses.dataclass(frozen=True)
class TokenIssuerItem:
    client_id: str
    state: str
    pkce_code_challenge: str
    nonce: str
    expires: float  # time.monotonic() deadline for the POST


@dataclasses.dataclass(frozen=True)
class TokenRequest:
    grant_type: str
    client_id: str
    state: str
    code: str
    code_verifier: str

    @classmethod
    def from_request(cls, data: object, /) -> typing.Self | None:
        if not isinstance(data, dict):
            return None
        fields: typing.Final = typing.cast(dict[str, object], data)
        if fields.keys() != {field.name for field in dataclasses.fields(cls)}:
            return None
        values: dict[str, str] = {}
        for name, value in fields.items():
            if not isinstance(value, str) or not value:
                return None
            values[name] = value
        return cls(**values)


# https://docs.python.org/3/library/collections.html#collections.OrderedDict
class TokenIssuerDict:
    cache: collections.OrderedDict[str, TokenIssuerItem]
    maxsize: int

    def __init__(self, maxsize: int = 1024) -> None:
        self.cache = collections.OrderedDict()
        self.maxsize = maxsize

    def __setitem__(self, key: str, value: TokenIssuerItem, /) -> None:
        self.cache[key] = value
        self.cache.move_to_end(key)
        if len(self.cache) > self.maxsize:
            self.cache.popitem(last=False)

    def __getitem__(self, key: str, /) -> TokenIssuerItem:
        return self.cache[key]

    def __delitem__(self, key: str, /) -> None:
        del self.cache[key]

    def clear(self) -> None:
        self.cache.clear()

    def get(self, key: str, default: TokenIssuerItem | None = None, /) -> TokenIssuerItem | None:
        return self.cache.get(key, default)

    def purge_expired(self, now: float, /) -> None:
        """Drop entries whose deadline has passed. Entries are kept in insertion order and every
        deadline is insertion time plus the same TTL, so the expired ones are all at the front."""
        while self.cache:
            key, item = next(iter(self.cache.items()))
            if item.expires >= now:
                break
            del self.cache[key]


class SSHVerifyingKey(typing.Protocol):
    """A client's ssh public key: a paramiko PKey, or a key type paramiko lacks."""

    @property
    def fingerprint(self) -> str: ...

    def verify_ssh_sig(self, data: bytes, msg: paramiko.Message, /) -> bool: ...


class TokenIssuerKeyStore:
    keys: dict[str, SSHVerifyingKey]

    def __init__(self) -> None:
        self.keys = {}

    def add(self, key: str, /) -> None:
        """Register an authorized_keys-style line. paramiko reads every key type it knows;
        ssh-mldsa44-ed25519, which it does not, is read here."""
        key_type, key_base64 = key.split()[:2]
        blob: typing.Final = base64.b64decode(key_base64)
        public_key: SSHVerifyingKey
        if key_type == MLDSA44Ed25519Key.NAME:
            public_key = MLDSA44Ed25519Key(blob)
        else:
            public_key = paramiko.PKey.from_type_string(key_type, blob)
        self.keys[public_key.fingerprint] = public_key

    def get(self, fingerprint: str, /) -> SSHVerifyingKey | None:
        return self.keys.get(fingerprint)

    def clear(self) -> None:
        return self.keys.clear()


class TokenIssuer:
    app: quart.Quart
    signer: AsyncJWTHelper
    keystore: TokenIssuerKeyStore
    cacher: TokenIssuerDict
    logger: logging.Logger
    nonce_route: str
    jwks_route: str
    verify_route: str
    well_known_route: str
    nonce_ttl: datetime.timedelta
    token_ttl: datetime.timedelta

    def __init__(
        self,
        app: quart.Quart,
        signer: AsyncJWTHelper,
        keystore: TokenIssuerKeyStore,
        /,
        nonce_route: str = "/nonce",
        jwks_route: str = "/jwks",
        verify_route: str = "/verify",
        well_known_route: str = "/.well-known/tokenauth.json",
        nonce_ttl: datetime.timedelta = datetime.timedelta(seconds=60),
        token_ttl: datetime.timedelta = datetime.timedelta(hours=12),
    ) -> None:

        self.app: typing.Final = app
        self.logger: typing.Final = app.logger
        self.keystore: typing.Final = keystore
        self.signer: typing.Final = signer
        self.cacher: typing.Final = TokenIssuerDict()

        self.nonce_route: typing.Final = nonce_route
        self.jwks_route: typing.Final = jwks_route
        self.verify_route: typing.Final = verify_route
        self.well_known_route: typing.Final = well_known_route
        self.nonce_ttl: typing.Final = nonce_ttl
        self.token_ttl: typing.Final = token_ttl

        @self.app.before_serving
        async def _setup_routes() -> None:
            self.cacher.clear()
            app.add_url_rule(self.well_known_route, view_func=self.route_well_known_get, methods=["GET"])
            app.add_url_rule(self.nonce_route, view_func=self.route_nonce_get, methods=["GET"])
            app.add_url_rule(self.nonce_route, view_func=self.route_nonce_post, methods=["POST"])
            app.add_url_rule(self.jwks_route, view_func=self.route_jwks_get, methods=["GET"])
            app.add_url_rule(self.verify_route, view_func=self.route_verify_get, methods=["GET"])

        @self.app.after_serving
        async def _teardown_routes() -> None:
            self.cacher.clear()

    async def generate_access_token(
        self,
        duration: datetime.timedelta,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        /,
        subject: str | None = None,
    ) -> str:

        return await self.signer.sign(AccessClaims.issue(duration, network, subject).to_json())

    @staticmethod
    def client_fingerprint(client_id: str, /) -> str | None:
        """The ssh key fingerprint a client_id encodes, or None if it is not valid base64url UTF-8."""
        try:
            # binascii.Error, non-ASCII input and UnicodeDecodeError are all ValueError
            return base64.urlsafe_b64decode(client_id).decode() or None
        except ValueError:
            return None

    async def route_nonce_get(self) -> quart.ResponseReturnValue:

        client_id: typing.Final = quart.request.args.get("client_id")
        state: typing.Final = quart.request.args.get("state")
        code_challenge: typing.Final = quart.request.args.get("code_challenge")
        if not client_id or not state or not code_challenge:
            quart.abort(http.HTTPStatus.BAD_REQUEST)
        if quart.request.args.get("code_challenge_method") != TokenPKCE.method:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        fingerprint: typing.Final = self.client_fingerprint(client_id)
        if fingerprint is None:
            quart.abort(http.HTTPStatus.BAD_REQUEST)
        if self.keystore.get(fingerprint) is None:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        now: typing.Final = time.monotonic()
        self.cacher.purge_expired(now)

        nonce_claim: typing.Final = {
            "client_id": client_id,
            "nonce": secrets.token_urlsafe(32),  # 256 bits
            "state": state,
        }

        self.cacher[state] = TokenIssuerItem(
            client_id=client_id,
            state=state,
            pkce_code_challenge=code_challenge,
            nonce=nonce_claim["nonce"],
            expires=now + self.nonce_ttl.total_seconds(),
        )

        return await self.signer.sign(nonce_claim)

    async def route_nonce_post(self) -> quart.ResponseReturnValue:

        # this is ugly, but it's written to fail as early
        # as possible at every step through the process.

        if not quart.request.is_json:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        try:
            data: object = await quart.request.get_json()
        except json.JSONDecodeError:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        token_request = TokenRequest.from_request(data)
        if token_request is None:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        state: typing.Final = token_request.state
        pkce_code_verifier: typing.Final = token_request.code_verifier
        try:
            nonce_signature: typing.Final = base64.urlsafe_b64decode(token_request.code.encode())
        except ValueError:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        cache_item = self.cacher.get(state)
        if not cache_item:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        # explicit delete so there can only be one attempt.
        del self.cacher[state]

        if token_request.client_id != cache_item.client_id:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        if time.monotonic() > cache_item.expires:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        pkce = TokenPKCE(cache_item.pkce_code_challenge)
        if not pkce.verify(pkce_code_verifier):
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        remote_client_id: typing.Final = self.client_fingerprint(cache_item.client_id)
        if remote_client_id is None:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        remote_public_key = self.keystore.get(remote_client_id)
        if not remote_public_key:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        signer_public_key = await self.signer.public_key()
        nonce: typing.Final = cache_item.nonce.encode() + signer_public_key.to_pem()

        signature_msg: typing.Final = paramiko.Message(nonce_signature)
        if not remote_public_key.verify_ssh_sig(nonce, signature_msg):
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        remote_addr: typing.Final = quart.request.remote_addr
        if not remote_addr:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        return await self.generate_access_token(
            self.token_ttl,
            ipaddress.ip_network(remote_addr),
            subject=remote_client_id,
        )

    async def route_well_known_get(self) -> quart.ResponseReturnValue:
        return TokenAuthConfig(
            nonce_endpoint=self.nonce_route,
            jwks_endpoint=self.jwks_route,
            verify_endpoint=self.verify_route,
        ).to_dict()

    async def route_jwks_get(self) -> quart.ResponseReturnValue:
        pubk = await self.signer.public_key()
        jwks = [pubk.to_dict() | {"use": "sig"}]
        return jwks

    async def route_verify_get(self) -> quart.ResponseReturnValue:

        scheme, _, access_token = quart.request.headers.get("authorization", "").strip().partition(" ")
        access_token = access_token.strip()
        if scheme.lower() != "bearer" or not access_token or " " in access_token:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        remote_addr: typing.Final = quart.request.remote_addr
        if not remote_addr:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        if not await TokenVerifier.verify_token(
            access_token,
            ipaddress.ip_address(remote_addr),
            await self.signer.public_key(),
            subject_validator=lambda sub: self.keystore.get(sub) is not None,
        ):
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        return ""
