import asyncio
import base64
import collections.abc
import dataclasses
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import typing

import cryptography.hazmat.primitives.asymmetric.ec as cryptography_ec
import ecdsa
import jose.backends
import jose.backends.cryptography_backend
import jose.constants
import jose.jws


class JWTHelper:

    logger: logging.Logger
    _private_key: jose.backends.base.Key | None = None
    _public_key: jose.backends.base.Key | None = None

    def _generate_key(self) -> jose.backends.base.Key:
        tkey = cryptography_ec.generate_private_key(cryptography_ec.SECP256R1())
        return jose.backends.cryptography_backend.CryptographyECKey(tkey, jose.constants.ALGORITHMS.ES256)

    def __init__(self, logger: logging.Logger, /, key: jose.backends.base.Key | None = None) -> None:
        self.logger: typing.Final = logger
        key = key or self._generate_key()
        if not key.is_public():
            self._private_key = key
        self._public_key = key.public_key()

    def public_key(self) -> jose.backends.base.Key:
        return self._public_key

    def sign(self, claims: bytes | typing.Mapping[str, typing.Any], /) -> str:
        if not self._private_key:
            raise jose.JWSError("no private key")
        else:
            private_key: typing.Final = self._private_key.to_dict()
            return jose.jws.sign(claims, private_key, algorithm=private_key["alg"])

    def verify(self, token: str, /) -> bytes | typing.Mapping[str, typing.Any]:
        public_key: typing.Final = self._public_key.to_dict()
        return jose.jws.verify(token, public_key, public_key["alg"], verify=True)


class AsyncJWTHelper:

    helper: JWTHelper

    def __init__(self, logger: logging.Logger, /, key: jose.backends.base.Key | None = None) -> None:
        self.helper = JWTHelper(logger, key=key)

    async def public_key(self) -> jose.backends.base.Key:
        return self.helper.public_key()

    async def sign(self, claims: bytes | typing.Mapping[str, typing.Any], /) -> str:
        return await asyncio.to_thread(self.helper.sign, claims)

    async def verify(self, token: str, /) -> bytes | typing.Mapping[str, typing.Any]:
        return await asyncio.to_thread(self.helper.verify, token)


class TokenPKCE:

    challenge: str | None
    verifier: str
    method: str = "S256"

    def __init__(self, challenge: str | None = None):
        self.challenge = challenge
        if challenge is None:
            sha256: typing.Final = hashlib.sha256()
            self.verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().replace("=", "")
            sha256.update(self.verifier.encode())
            self.challenge = base64.urlsafe_b64encode(sha256.digest()).decode().replace("=", "")

    def verify(self, verifier: str, /):
        sha256: typing.Final = hashlib.sha256()
        sha256.update(verifier.encode())
        challenge = base64.urlsafe_b64encode(sha256.digest()).decode().replace("=", "")
        return hmac.compare_digest(self.challenge or "", challenge)


class TokenUtils:

    @staticmethod
    def read_signing_key(filename: os.PathLike) -> jose.backends.base.Key | None:
        if os.path.exists(filename):
            with open(filename) as ifp:
                tkey = ecdsa.SigningKey.from_pem(ifp.read())
                return jose.backends.cryptography_backend.CryptographyECKey(
                    tkey, jose.constants.ALGORITHMS.ES256
                )
        return None


@dataclasses.dataclass(frozen=True)
class AccessClaims:

    iat: int
    exp: int
    ipn: str
    ses: str
    sub: str | None = None

    @classmethod
    def issue(
        cls,
        duration: datetime.timedelta,
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        /,
        subject: str | None = None,
    ) -> typing.Self:
        now = datetime.datetime.now(tz=datetime.timezone.utc)
        return cls(
            iat=int(now.timestamp()),
            exp=int((now + duration).timestamp()),
            ipn=str(network),
            ses=secrets.token_urlsafe(32),
            sub=subject,
        )

    def to_json(self) -> bytes:
        claims = dataclasses.asdict(self)
        if self.sub is None:
            del claims["sub"]  # operator-issued network tokens carry no subject
        return json.dumps(claims).encode()

    @classmethod
    def from_payload(cls, payload: bytes | str | typing.Mapping[str, typing.Any], /) -> typing.Self | None:

        if isinstance(payload, (bytes, str)):
            try:
                payload = json.loads(payload)
            except ValueError:
                return None
        if not isinstance(payload, dict):
            return None
        try:
            return cls(
                iat=int(payload["iat"]),
                exp=int(payload["exp"]),
                ipn=str(payload["ipn"]),
                ses=str(payload["ses"]),
                sub=payload.get("sub"),
            )
        except (KeyError, TypeError, ValueError):
            return None

    @property
    def issued_at(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(self.iat, datetime.timezone.utc)

    @property
    def expires_at(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(self.exp, datetime.timezone.utc)

    @property
    def network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return ipaddress.ip_network(self.ipn)


@dataclasses.dataclass(frozen=True)
class TokenAuthConfig:
    """The /.well-known/tokenauth.json discovery document: the route paths a
    client needs to drive the token exchange. Values are server-relative paths,
    resolved by the client against the URL it fetched this document from — so the
    server never has to know its own external host."""

    nonce_endpoint: str
    jwks_endpoint: str
    verify_endpoint: str

    def to_dict(self) -> dict[str, str]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: typing.Any, /) -> typing.Self | None:
        if not isinstance(data, dict):
            return None
        try:
            return cls(**{field.name: str(data[field.name]) for field in dataclasses.fields(cls)})
        except (KeyError, TypeError):
            return None


class TokenVerifier:

    @staticmethod
    async def verify_token(
        access_token: str,
        client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        public_key: jose.backends.base.Key | dict,
        /,
        subject_validator: collections.abc.Callable[[str], bool] | None = None,
    ) -> bool:

        if isinstance(public_key, jose.backends.base.Key):
            public_key = public_key.to_dict()

        try:
            decoded_access_token = jose.jws.verify(access_token, public_key, public_key["alg"])
        except jose.JWSError:
            return False

        claims = AccessClaims.from_payload(decoded_access_token)
        if claims is None:
            return False

        if subject_validator is not None and claims.sub is not None and not subject_validator(claims.sub):
            return False

        now = datetime.datetime.now(tz=datetime.timezone.utc).replace(microsecond=0).timestamp()
        if claims.iat > now:
            return False
        if claims.exp <= now:
            return False

        try:
            token_ip_network = claims.network
        except ValueError:
            return False

        return client_ip in token_ip_network
