import base64
import collections
import contextlib
import dataclasses
import datetime
import http.client
import ipaddress
import json
import logging
import secrets
import typing

import paramiko.agent
import paramiko.message
import quart

from .common import AccessClaims, AsyncJWTHelper, TokenAuthConfig, TokenPKCE, TokenVerifier


@dataclasses.dataclass(frozen=True)
class TokenIssuerItem:
    client_id: str
    state: str
    pkce_code_challenge: str
    nonce: str


@dataclasses.dataclass(frozen=True)
class TokenRequest:

    grant_type: str
    client_id: str
    state: str
    code: str
    code_verifier: str

    @classmethod
    def from_request(cls, data: typing.Any, /) -> typing.Self | None:
        if not isinstance(data, dict):
            return None
        if data.keys() != {field.name for field in dataclasses.fields(cls)}:
            return None
        if not all(isinstance(value, str) and value for value in data.values()):
            return None
        return cls(**data)


# https://docs.python.org/3/library/collections.html#collections.OrderedDict
class TokenIssuerDict:

    cache: collections.OrderedDict

    def __init__(self, maxsize=1024):
        self.cache = collections.OrderedDict()
        self.maxsize = maxsize

    def __setitem__(self, key, value):
        self.cache[key] = value
        self.cache.move_to_end(key)
        if len(self.cache) > self.maxsize:
            self.cache.popitem(last=False)

    def __getitem__(self, key) -> TokenIssuerItem:
        return self.cache[key]

    def __delitem__(self, key):
        del self.cache[key]

    def clear(self):
        self.cache.clear()

    def get(self, key, default=None) -> TokenIssuerItem | None:
        return self.cache.get(key, default)


class TokenIssuerKeyStore:

    keys: dict[str, paramiko.PKey]

    def __init__(self):
        self.keys = dict()

    def add(self, key: str, /):
        key_type, key_base64 = key.split()[:2]
        public_key = paramiko.PKey.from_type_string(key_type, base64.b64decode(key_base64))
        self.keys[public_key.fingerprint] = public_key

    def get(self, fingerprint: str, /) -> paramiko.PKey:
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

    async def route_nonce_get(self) -> quart.ResponseReturnValue:

        query_required_keys = {"client_id", "state", "code_challenge"}
        for key in query_required_keys:
            if not quart.request.args.get(key):
                quart.abort(http.HTTPStatus.BAD_REQUEST)

        nonce_claim: typing.Final = {
            "client_id": quart.request.args.get("client_id"),
            "nonce": secrets.token_urlsafe(16),
            "state": quart.request.args.get("state"),
        }

        self.cacher[nonce_claim["state"]] = TokenIssuerItem(
            client_id=nonce_claim["client_id"],
            state=nonce_claim["state"],
            pkce_code_challenge=quart.request.args.get("code_challenge", ""),
            nonce=nonce_claim["nonce"],
        )

        return await self.signer.sign(nonce_claim)

    async def route_nonce_post(self) -> quart.ResponseReturnValue:

        # this is ugly, but it's written to fail as early
        # as possible at every step through the process.

        if not quart.request.is_json:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        try:
            data = await quart.request.get_json()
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

        pkce = TokenPKCE(cache_item.pkce_code_challenge)
        if not pkce.verify(pkce_code_verifier):
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        remote_client_id = None
        with contextlib.suppress(Exception):
            remote_client_id = base64.urlsafe_b64decode(cache_item.client_id).decode()
        if not remote_client_id:
            quart.abort(http.HTTPStatus.BAD_REQUEST)

        remote_public_key = self.keystore.get(remote_client_id)
        if not remote_public_key:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        signer_public_key = await self.signer.public_key()
        nonce: typing.Final = cache_item.nonce.encode() + signer_public_key.to_pem()

        signature_msg: typing.Final = paramiko.Message(nonce_signature)
        if not remote_public_key.verify_ssh_sig(nonce, signature_msg):
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        return await self.generate_access_token(
            datetime.timedelta(hours=12),
            ipaddress.ip_network(quart.request.remote_addr),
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

        authorization_header = quart.request.headers.get("authorization")
        if not authorization_header:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        access_token = authorization_header.split()[-1]
        if not access_token:
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        if not await TokenVerifier.verify_token(
            access_token,
            ipaddress.ip_address(quart.request.remote_addr),
            await self.signer.public_key(),
            subject_validator=lambda sub: self.keystore.get(sub) is not None,
        ):
            quart.abort(http.HTTPStatus.UNAUTHORIZED)

        return ""
