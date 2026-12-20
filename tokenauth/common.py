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
import cryptography.hazmat.primitives.serialization as crypto_serialization
import jwt
import jwt.algorithms
import jwt.api_jws

# How far a token's iat may be ahead of the local clock (clock skew between issuer and verifier).
# exp gets no leeway.
IAT_LEEWAY: typing.Final = datetime.timedelta(seconds=30)


class TokenSignatureError(Exception):
    """A token could not be signed or failed verification."""


class JWSCodec(typing.Protocol):
    """The part of PyJWT's PyJWS used here, typed for ES256 keys (PyJWS.decode has an untyped **kwargs)."""

    def encode(
        self, payload: bytes, key: cryptography_ec.EllipticCurvePrivateKey, algorithm: str | None = None
    ) -> str: ...

    def decode(
        self,
        jwt: str | bytes,
        key: cryptography_ec.EllipticCurvePublicKey,
        algorithms: collections.abc.Sequence[str] | None = None,
    ) -> bytes: ...


JWS: typing.Final = typing.cast(JWSCodec, jwt.api_jws.PyJWS())


class ECKey:
    """An ES256 (P-256) key: private for the issuer, public for verifiers."""

    ALGORITHM: typing.Final = "ES256"

    _key: cryptography_ec.EllipticCurvePrivateKey | cryptography_ec.EllipticCurvePublicKey

    def __init__(
        self, key: cryptography_ec.EllipticCurvePrivateKey | cryptography_ec.EllipticCurvePublicKey, /
    ) -> None:
        if not isinstance(key.curve, cryptography_ec.SECP256R1):
            raise TypeError(f"{self.ALGORITHM} needs a P-256 key, not {key.curve.name}")
        self._key = key

    @classmethod
    def generate(cls) -> typing.Self:
        return cls(cryptography_ec.generate_private_key(cryptography_ec.SECP256R1()))

    @classmethod
    def from_pem(cls, data: bytes, /) -> typing.Self:
        key: typing.Final = crypto_serialization.load_pem_private_key(data, password=None)
        if not isinstance(key, cryptography_ec.EllipticCurvePrivateKey):
            raise TypeError("signing key is not an EC private key")
        return cls(key)

    @classmethod
    def from_jwk(cls, data: collections.abc.Mapping[str, typing.Any], /) -> typing.Self:
        try:
            key: typing.Final = jwt.PyJWK(dict(data), cls.ALGORITHM).key
        except jwt.PyJWTError as ex:
            raise ValueError(f"unusable JWK: {type(ex).__name__}") from ex
        if not isinstance(key, cryptography_ec.EllipticCurvePublicKey):
            raise TypeError("JWK is not an EC public key")
        return cls(key)

    def is_public(self) -> bool:
        return isinstance(self._key, cryptography_ec.EllipticCurvePublicKey)

    def public_key(self) -> typing.Self:
        if isinstance(self._key, cryptography_ec.EllipticCurvePrivateKey):
            return type(self)(self._key.public_key())
        return self

    def _public(self) -> cryptography_ec.EllipticCurvePublicKey:
        if isinstance(self._key, cryptography_ec.EllipticCurvePrivateKey):
            return self._key.public_key()
        return self._key

    def to_pem(self) -> bytes:
        """The public key as SubjectPublicKeyInfo PEM: the bytes both sides bind into the nonce."""
        return self._public().public_bytes(
            crypto_serialization.Encoding.PEM, crypto_serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def to_dict(self) -> dict[str, str]:
        """The public JWK. "alg" is kept so older python-jose clients can still construct the key."""
        jwk: typing.Final = jwt.algorithms.ECAlgorithm.to_jwk(self._public(), as_dict=True)
        return {"alg": self.ALGORITHM} | {name: str(value) for name, value in jwk.items()}

    def sign(self, payload: bytes, /) -> str:
        if not isinstance(self._key, cryptography_ec.EllipticCurvePrivateKey):
            raise TokenSignatureError("no private key")
        return JWS.encode(payload, self._key, algorithm=self.ALGORITHM)

    def verify(self, token: str, /) -> bytes:
        try:
            return JWS.decode(token, self._public(), algorithms=[self.ALGORITHM])
        except (jwt.PyJWTError, UnicodeError) as ex:
            # UnicodeError: PyJWS encodes the token to UTF-8 before parsing (a lone surrogate fails there)
            raise TokenSignatureError(type(ex).__name__) from ex


class JWTHelper:
    logger: logging.Logger
    _private_key: ECKey | None = None
    _public_key: ECKey

    def __init__(self, logger: logging.Logger, /, key: ECKey | None = None) -> None:
        self.logger = logger
        key = key or ECKey.generate()
        if not key.is_public():
            self._private_key = key
        self._public_key = key.public_key()

    def public_key(self) -> ECKey:
        return self._public_key

    def sign(self, claims: bytes | collections.abc.Mapping[str, typing.Any], /) -> str:
        if self._private_key is None:
            raise TokenSignatureError("no private key")
        if not isinstance(claims, bytes):
            claims = json.dumps(claims, separators=(",", ":")).encode()
        return self._private_key.sign(claims)

    def verify(self, token: str, /) -> bytes:
        return self._public_key.verify(token)


class AsyncJWTHelper:
    helper: JWTHelper

    def __init__(self, logger: logging.Logger, /, key: ECKey | None = None) -> None:
        self.helper = JWTHelper(logger, key=key)

    async def public_key(self) -> ECKey:
        return self.helper.public_key()

    async def sign(self, claims: bytes | collections.abc.Mapping[str, typing.Any], /) -> str:
        return await asyncio.to_thread(self.helper.sign, claims)

    async def verify(self, token: str, /) -> bytes:
        return await asyncio.to_thread(self.helper.verify, token)


class TokenPKCE:
    """RFC 7636 PKCE with S256. Without a challenge it makes a fresh verifier and its challenge (client);
    with one it only checks verifiers against it (issuer)."""

    method: typing.Final = "S256"

    challenge: str
    verifier: str

    def __init__(self, challenge: str | None = None):
        if challenge is None:
            self.verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
            challenge = self.s256(self.verifier)
        self.challenge = challenge

    @staticmethod
    def s256(verifier: str, /) -> str:
        return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    def verify(self, verifier: str, /) -> bool:
        return hmac.compare_digest(self.challenge, self.s256(verifier))


class TokenUtils:
    @staticmethod
    def read_signing_key(filename: os.PathLike[str] | str, /) -> ECKey | None:
        try:
            with open(filename, "rb") as ifp:
                return ECKey.from_pem(ifp.read())
        except FileNotFoundError:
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
        now = datetime.datetime.now(tz=datetime.UTC)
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
        subject: typing.Final = payload.get("sub")
        if subject is not None and not isinstance(subject, str):
            return None
        try:
            network: typing.Final = str(payload["ipn"])
            ipaddress.ip_network(network)  # must parse, so the network property cannot raise
            return cls(
                iat=int(payload["iat"]),
                exp=int(payload["exp"]),
                ipn=network,
                ses=str(payload["ses"]),
                sub=subject,
            )
        except KeyError, TypeError, ValueError:
            return None

    @property
    def issued_at(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(self.iat, datetime.UTC)

    @property
    def expires_at(self) -> datetime.datetime:
        return datetime.datetime.fromtimestamp(self.exp, datetime.UTC)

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
    def from_dict(cls, data: object, /) -> typing.Self | None:
        if not isinstance(data, dict):
            return None
        fields: typing.Final = typing.cast(dict[str, object], data)
        try:
            return cls(**{field.name: str(fields[field.name]) for field in dataclasses.fields(cls)})
        except KeyError, TypeError:
            return None


class TokenVerifier:
    @staticmethod
    async def verify_token(
        access_token: str,
        client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
        public_key: ECKey | collections.abc.Mapping[str, typing.Any],
        /,
        subject_validator: collections.abc.Callable[[str], bool] | None = None,
        iat_leeway: datetime.timedelta = IAT_LEEWAY,
    ) -> bool:

        if not isinstance(public_key, ECKey):
            try:
                public_key = ECKey.from_jwk(public_key)
            except ValueError, TypeError:
                return False

        try:
            decoded_access_token = public_key.verify(access_token)
        except TokenSignatureError:
            return False

        claims = AccessClaims.from_payload(decoded_access_token)
        if claims is None:
            return False

        if subject_validator is not None and claims.sub is not None and not subject_validator(claims.sub):
            return False

        now = datetime.datetime.now(tz=datetime.UTC).replace(microsecond=0).timestamp()
        if claims.iat > now + iat_leeway.total_seconds():
            return False
        if claims.exp <= now:
            return False

        return client_ip in claims.network
