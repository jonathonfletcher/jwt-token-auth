"""Behaviour tests for tokenauth.

They use only the package's own API, so they hold whichever JOSE library sits underneath.
No test reaches the network: the issuer runs in-process through Quart's test client.
"""

import asyncio
import base64
import collections.abc
import concurrent.futures
import datetime
import hashlib
import hmac
import http
import http.client
import ipaddress
import json
import logging
import pathlib
import typing
import urllib.error
import urllib.parse
import urllib.request

import cryptography.hazmat.primitives.asymmetric.ec as cryptography_ec
import cryptography.hazmat.primitives.asymmetric.ed25519 as cryptography_ed25519
import cryptography.hazmat.primitives.asymmetric.mldsa as cryptography_mldsa
import cryptography.hazmat.primitives.serialization as crypto_serialization
import paramiko
import paramiko.agent
import pytest
import quart
import quart.typing

import tokenauth

LOGGER: typing.Final = logging.getLogger("tests")
CLIENT_ADDRESS: typing.Final = "127.0.0.1"
JWKS_FIELDS: typing.Final = frozenset({"alg", "kty", "crv", "x", "y", "use"})


def b64url_uint(value: int, size: int, /) -> str:
    return base64.urlsafe_b64encode(value.to_bytes(size, "big")).decode().rstrip("=")


def expected_jwk(key: cryptography_ec.EllipticCurvePrivateKey, /) -> dict[str, str]:
    numbers: typing.Final = key.public_key().public_numbers()
    return {
        "alg": "ES256",
        "kty": "EC",
        "crv": "P-256",
        "x": b64url_uint(numbers.x, 32),
        "y": b64url_uint(numbers.y, 32),
    }


def b64url_json(value: dict[str, str], /) -> str:
    return base64.urlsafe_b64encode(json.dumps(value).encode()).decode().rstrip("=")


def forge(token: str, header: dict[str, str], secret: bytes | None, /) -> str:
    """Re-sign the token's payload under a different header: unsigned, or HMAC with the given secret."""
    payload: typing.Final = token.split(".")[1]
    signing_input: typing.Final = f"{b64url_json(header)}.{payload}"
    if secret is None:
        return f"{signing_input}."
    mac: typing.Final = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{base64.urlsafe_b64encode(mac).decode().rstrip('=')}"


def tamper(token: str, /) -> str:
    header, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["ipn"] = "0.0.0.0/0"
    forged = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return f"{header}.{forged}.{signature}"


class StaticTransport:
    """Stands in for TokenHTTPHelper: answers successive GETs with fixed results, in order."""

    def __init__(self, *responses: typing.Any) -> None:
        self.responses: typing.Final = iter(responses)

    def get(
        self, url: str | urllib.parse.ParseResult, /, headers: dict[str, str] | None = None
    ) -> tokenauth.TokenHTTPResult:
        return tokenauth.TokenHTTPResult(http.HTTPStatus.OK, next(self.responses))

    def post(
        self, url: str | urllib.parse.ParseResult, data: dict[str, typing.Any], /
    ) -> tokenauth.TokenHTTPResult:
        raise AssertionError(f"unexpected POST to {url!r}")


class AgentLikeKey:
    """An in-memory ssh key that signs the way a paramiko AgentKey does: it returns bytes."""

    def __init__(self, key: paramiko.PKey, /) -> None:
        self.key: typing.Final = key

    @property
    def fingerprint(self) -> str:
        return self.key.fingerprint

    def sign_ssh_data(self, data: bytes, /) -> bytes:
        return self.key.sign_ssh_data(data).asbytes()


class BridgeTransport:
    """Stands in for TokenHTTPHelper: runs the synchronous client's requests
    against an in-process Quart test client on the event loop that owns it."""

    post_client_id: str | None
    statuses: list[int]

    def __init__(self, client: quart.typing.TestClientProtocol, loop: asyncio.AbstractEventLoop, /) -> None:
        self.client: typing.Final = client
        self.loop: typing.Final = loop
        self.post_client_id = None
        self.statuses = []

    def _run(
        self,
        factory: collections.abc.Callable[[], collections.abc.Coroutine[typing.Any, typing.Any, typing.Any]],
        /,
    ) -> tokenauth.TokenHTTPResult:
        future: concurrent.futures.Future[typing.Any] = asyncio.run_coroutine_threadsafe(factory(), self.loop)
        return future.result(timeout=30)

    async def _result(self, response: typing.Any, /) -> tokenauth.TokenHTTPResult:
        self.statuses.append(response.status_code)
        body: str = (await response.get_data()).decode()
        data: typing.Any = body
        if response.mimetype in ("application/json", "text/plain"):
            data = json.loads(body)
        return tokenauth.TokenHTTPResult(http.HTTPStatus(response.status_code), data)

    def get(
        self, url: str | urllib.parse.ParseResult, /, headers: dict[str, str] | None = None
    ) -> tokenauth.TokenHTTPResult:
        parsed: typing.Final = (
            url if isinstance(url, urllib.parse.ParseResult) else urllib.parse.urlparse(url)
        )

        async def call() -> tokenauth.TokenHTTPResult:
            response = await self.client.get(
                parsed.path,
                query_string=dict(urllib.parse.parse_qsl(parsed.query)),
                headers=headers or {},
                scope_base={"client": (CLIENT_ADDRESS, 50000)},
            )
            return await self._result(response)

        return self._run(call)

    def post(
        self, url: str | urllib.parse.ParseResult, data: dict[str, typing.Any], /
    ) -> tokenauth.TokenHTTPResult:
        parsed: typing.Final = (
            url if isinstance(url, urllib.parse.ParseResult) else urllib.parse.urlparse(url)
        )

        if self.post_client_id is not None:
            data = data | {"client_id": self.post_client_id}

        async def call() -> tokenauth.TokenHTTPResult:
            response = await self.client.post(
                parsed.path, json=data, scope_base={"client": (CLIENT_ADDRESS, 50000)}
            )
            return await self._result(response)

        return self._run(call)


class IssuerFixture:
    """An issuer app with one registered client ssh key, plus that key."""

    def __init__(
        self,
        /,
        nonce_ttl: datetime.timedelta = datetime.timedelta(seconds=60),
        token_ttl: datetime.timedelta = datetime.timedelta(hours=12),
    ) -> None:
        self.app: typing.Final = quart.Quart("tests")
        self.signer: typing.Final = tokenauth.AsyncJWTHelper(LOGGER)
        self.keystore: typing.Final = tokenauth.TokenIssuerKeyStore()
        self.issuer: typing.Final = tokenauth.TokenIssuer(
            self.app, self.signer, self.keystore, nonce_ttl=nonce_ttl, token_ttl=token_ttl
        )
        self.client_key: typing.Final = paramiko.ECDSAKey.generate()
        self.keystore.add(f"{self.client_key.get_name()} {self.client_key.get_base64()}")

    def jwks(self) -> list[dict[str, str]]:
        async def fetch() -> list[dict[str, str]]:
            async with self.app.test_app() as test_app:
                response = await test_app.test_client().get("/jwks")
                return typing.cast(list[dict[str, str]], await response.get_json())

        return asyncio.run(fetch())

    def token(self, network: str = f"{CLIENT_ADDRESS}/32", duration: float = 3600, /) -> str:
        return asyncio.run(
            self.issuer.generate_access_token(
                datetime.timedelta(seconds=duration), ipaddress.ip_network(network)
            )
        )


def client_with_jwks(jwks: typing.Any, /, *later: typing.Any) -> tokenauth.TokenClient:
    """A client whose discovery and JWKS GETs get fixed answers; later GETs get *later, in order."""
    discovery = tokenauth.TokenAuthConfig(
        nonce_endpoint="/nonce", jwks_endpoint="/jwks", verify_endpoint="/verify"
    )
    return tokenauth.TokenClient(logger=LOGGER, transport=StaticTransport(discovery.to_dict(), jwks, *later))


def verify(
    token: str,
    public_key: tokenauth.ECKey | collections.abc.Mapping[str, typing.Any],
    address: str = CLIENT_ADDRESS,
    /,
    subject_validator: collections.abc.Callable[[str], bool] | None = None,
) -> bool:
    return asyncio.run(
        tokenauth.TokenVerifier.verify_token(
            token, ipaddress.ip_address(address), public_key, subject_validator=subject_validator
        )
    )


def test_sign_verify_round_trip_bytes_and_mapping() -> None:
    helper = tokenauth.JWTHelper(LOGGER)
    assert json.loads(helper.verify(helper.sign(b'{"a": 1}'))) == {"a": 1}
    assert json.loads(helper.verify(helper.sign({"b": "two"}))) == {"b": "two"}


def test_verify_token_accepts_valid_token() -> None:
    fixture = IssuerFixture()
    token = fixture.token()
    assert verify(token, fixture.signer.helper.public_key())
    assert verify(token, fixture.jwks()[0])


def test_verify_token_rejects_bad_tokens() -> None:
    fixture = IssuerFixture()
    public_key = fixture.signer.helper.public_key()
    token = fixture.token()
    assert not verify(tamper(token), public_key)
    assert not verify("not-a-token", public_key)
    assert not verify("a.b.c", public_key)
    assert not verify(token, tokenauth.JWTHelper(LOGGER).public_key())
    assert not verify(fixture.token(f"{CLIENT_ADDRESS}/32", -60), public_key)
    assert not verify(token, public_key, "10.0.0.1")
    assert not verify("\ud800.x.y", public_key)


def test_verify_token_rejects_algorithm_substitution() -> None:
    fixture = IssuerFixture()
    public_key = fixture.signer.helper.public_key()
    token = fixture.token()
    assert not verify(forge(token, {"alg": "none", "typ": "JWT"}, None), public_key)
    assert not verify(forge(token, {"alg": "HS256", "typ": "JWT"}, public_key.to_pem()), public_key)
    assert not verify(forge(token, {"alg": "HS256", "typ": "JWT"}, public_key.to_pem()), fixture.jwks()[0])


def test_verify_token_subject_validator() -> None:
    fixture = IssuerFixture()
    token = asyncio.run(
        fixture.issuer.generate_access_token(
            datetime.timedelta(hours=1), ipaddress.ip_network(f"{CLIENT_ADDRESS}/32"), subject="someone"
        )
    )
    public_key = fixture.signer.helper.public_key()
    assert verify(token, public_key, subject_validator=lambda sub: sub == "someone")
    assert not verify(token, public_key, subject_validator=lambda sub: sub == "other")


def test_jwks_route_serves_public_key_only() -> None:
    jwks = IssuerFixture().jwks()
    assert len(jwks) == 1
    assert set(jwks[0]) == JWKS_FIELDS
    assert (jwks[0]["alg"], jwks[0]["kty"], jwks[0]["crv"], jwks[0]["use"]) == ("ES256", "EC", "P-256", "sig")


def test_jwks_route_serves_the_signing_key(tmp_path: pathlib.Path) -> None:
    key = cryptography_ec.generate_private_key(cryptography_ec.SECP256R1())
    keyfile = tmp_path / "signingkey.txt"
    keyfile.write_bytes(
        key.private_bytes(
            crypto_serialization.Encoding.PEM,
            crypto_serialization.PrivateFormat.PKCS8,
            crypto_serialization.NoEncryption(),
        )
    )
    loaded = tokenauth.TokenUtils.read_signing_key(keyfile)
    assert loaded is not None
    served = loaded.to_dict()
    assert served == expected_jwk(key)


def test_client_jwks_verify_issuer_tokens() -> None:
    fixture = IssuerFixture()
    client = client_with_jwks(fixture.jwks())
    assert len(client.jwks) == 1
    token = fixture.token()
    assert json.loads(client.jwks[0].verify(token))["ipn"] == f"{CLIENT_ADDRESS}/32"
    decoded = tokenauth.Token(token, client.jwks[0])
    assert decoded.valid
    assert decoded.ipn == ipaddress.ip_network(f"{CLIENT_ADDRESS}/32")


def test_read_signing_key_pem(tmp_path: pathlib.Path) -> None:
    key = cryptography_ec.generate_private_key(cryptography_ec.SECP256R1())
    keyfile = tmp_path / "signingkey.txt"
    keyfile.write_bytes(
        key.private_bytes(
            crypto_serialization.Encoding.PEM,
            crypto_serialization.PrivateFormat.TraditionalOpenSSL,
            crypto_serialization.NoEncryption(),
        )
    )
    loaded = tokenauth.TokenUtils.read_signing_key(keyfile)
    assert loaded is not None
    token = tokenauth.JWTHelper(LOGGER, key=loaded).sign(b'{"k": "v"}')
    client = client_with_jwks([expected_jwk(key)])
    assert json.loads(client.jwks[0].verify(token)) == {"k": "v"}
    assert tokenauth.TokenUtils.read_signing_key(tmp_path / "missing.txt") is None


def with_issuer_client[T](
    fixture: IssuerFixture,
    fn: collections.abc.Callable[[tokenauth.TokenClient, BridgeTransport], T],
    /,
) -> T:
    """Run fn on a worker thread with a TokenClient wired to the fixture's serving issuer,
    holding the fixture's registered client key (as an agent-like key that signs to bytes)."""

    def run_client(transport: BridgeTransport, /) -> T:
        client = tokenauth.TokenClient(logger=LOGGER, transport=transport)
        client.private_key = AgentLikeKey(fixture.client_key)
        client.client_id = client_id_of(fixture.client_key)
        return fn(client, transport)

    async def scenario() -> T:
        async with fixture.app.test_app() as test_app:
            transport = BridgeTransport(test_app.test_client(), asyncio.get_running_loop())
            return await asyncio.to_thread(run_client, transport)

    return asyncio.run(scenario())


def run_exchange(
    fixture: IssuerFixture,
    /,
    as_agent: bool = True,
    stale_jwks: bool = False,
    post_client_id: str | None = None,
    client_id: str | None = None,
    statuses: list[int] | None = None,
) -> tuple[tokenauth.Token | None, bool]:
    """Drive a TokenClient through the whole exchange against the fixture's issuer.

    as_agent: False signs with the in-memory PKey itself (which returns a Message).
    stale_jwks: replace the client's issuer keys with an unrelated key before the exchange,
    as if the issuer had restarted with a new key.
    post_client_id: send this client_id in the token POST instead of the one from the nonce GET.
    client_id: use this client_id in both requests instead of the one derived from the key.
    statuses: collects the HTTP status of every request, in order."""

    def exchange(
        client: tokenauth.TokenClient, transport: BridgeTransport, /
    ) -> tuple[tokenauth.Token | None, bool]:
        transport.post_client_id = post_client_id
        if stale_jwks:
            client.jwks = [tokenauth.JWTHelper(LOGGER, key=tokenauth.ECKey.generate().public_key())]
        if not as_agent:
            client.private_key = fixture.client_key
        if client_id is not None:
            client.client_id = client_id
        token = client.access_token
        result = token, token is not None and client.verify(token)
        if statuses is not None:
            statuses.extend(transport.statuses)
        return result

    return with_issuer_client(fixture, exchange)


@pytest.mark.parametrize("as_agent", [True, False], ids=["agent-key-bytes", "pkey-message"])
def test_full_exchange_through_issuer(as_agent: bool) -> None:
    fixture = IssuerFixture()
    token, verified = run_exchange(fixture, as_agent=as_agent)
    assert token is not None
    assert token.valid
    assert token.ipn == ipaddress.ip_network(f"{CLIENT_ADDRESS}/32")
    assert verified


def test_client_refetches_jwks_after_issuer_key_change() -> None:
    token, verified = run_exchange(IssuerFixture(), stale_jwks=True)
    assert token is not None
    assert token.valid
    assert verified


def test_client_keeps_jwks_when_refetch_gives_none() -> None:
    fixture = IssuerFixture()
    stranger_nonce = tokenauth.JWTHelper(LOGGER).sign({"nonce": "n", "state": "s"})
    # discovery, JWKS, then a nonce signed by an unknown key, then an empty JWKS on the refetch
    client = client_with_jwks(fixture.jwks(), stranger_nonce, [])
    client.private_key = AgentLikeKey(paramiko.ECDSAKey.generate())
    assert client.access_token is None
    assert len(client.jwks) == 1
    assert json.loads(client.jwks[0].verify(fixture.token()))["ipn"] == f"{CLIENT_ADDRESS}/32"


def test_issuer_rejects_expired_nonce() -> None:
    # a negative TTL makes every nonce already expired when the client posts it back
    token, verified = run_exchange(IssuerFixture(nonce_ttl=datetime.timedelta(seconds=-1)))
    assert token is None
    assert not verified


@pytest.mark.parametrize(
    ("header", "status"),
    [
        ("Bearer {token}", http.HTTPStatus.OK),
        ("bearer  {token} ", http.HTTPStatus.OK),
        ("Basic {token}", http.HTTPStatus.UNAUTHORIZED),
        ("{token}", http.HTTPStatus.UNAUTHORIZED),
        ("Bearer", http.HTTPStatus.UNAUTHORIZED),
        ("Bearer   ", http.HTTPStatus.UNAUTHORIZED),
        ("Bearer x {token}", http.HTTPStatus.UNAUTHORIZED),
        (None, http.HTTPStatus.UNAUTHORIZED),
    ],
)
def test_verify_route_requires_bearer(header: str | None, status: http.HTTPStatus) -> None:
    fixture = IssuerFixture()
    token = fixture.token()

    async def call() -> int:
        async with fixture.app.test_app() as test_app:
            headers = {} if header is None else {"Authorization": header.format(token=token)}
            response = await test_app.test_client().get(
                "/verify", headers=headers, scope_base={"client": (CLIENT_ADDRESS, 50000)}
            )
            return response.status_code

    assert asyncio.run(call()) == status


def test_issuer_rejects_post_client_id_mismatch() -> None:
    other = base64.urlsafe_b64encode(paramiko.ECDSAKey.generate().fingerprint.encode()).decode()
    token, verified = run_exchange(IssuerFixture(), post_client_id=other)
    assert token is None
    assert not verified


@pytest.mark.parametrize(
    "jwk",
    [
        {},
        {"kty": "EC"},
        {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"},
        {"kty": "oct", "k": "c2VjcmV0"},
    ],
    ids=["empty", "kty-only", "bad-point", "symmetric"],
)
def test_verify_token_bad_jwk_is_false(jwk: dict[str, str]) -> None:
    assert not verify(IssuerFixture().token(), jwk)


def test_verify_token_rejects_non_string_subject() -> None:
    fixture = IssuerFixture()
    now = int(datetime.datetime.now(tz=datetime.UTC).timestamp())
    token = fixture.signer.helper.sign(
        {"iat": now - 10, "exp": now + 3600, "ipn": f"{CLIENT_ADDRESS}/32", "ses": "s", "sub": 5}
    )
    seen: list[object] = []

    def validator(sub: str) -> bool:
        seen.append(sub)
        return True

    assert not verify(token, fixture.signer.helper.public_key(), subject_validator=validator)
    assert seen == []


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timed out"),
        http.client.RemoteDisconnected("closed"),
        http.client.IncompleteRead(b""),
        urllib.error.URLError("refused"),
    ],
    ids=["timeout", "remote-disconnected", "incomplete-read", "url-error"],
)
def test_http_helper_maps_transport_errors(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    def fail(*args: object, **kwargs: object) -> typing.NoReturn:
        raise error

    monkeypatch.setattr(urllib.request, "urlopen", fail)
    result = tokenauth.TokenHTTPHelper().get("http://127.0.0.1:9/")
    assert result == tokenauth.TokenHTTPResult(http.HTTPStatus.REQUEST_TIMEOUT, None)


@pytest.mark.parametrize(
    "client_id", ["é", "a", "__4=", "!!!"], ids=["non-ascii", "bad-padding", "not-utf8", "empty"]
)
def test_issuer_bad_client_id_is_400(client_id: str) -> None:
    statuses: list[int] = []
    token, _ = run_exchange(IssuerFixture(), client_id=client_id, statuses=statuses)
    assert token is None
    assert statuses[-1] == http.HTTPStatus.BAD_REQUEST


def nonce_requests(
    fixture: IssuerFixture, *client_ids: str, method: str | None = "S256"
) -> list[tuple[int, int]]:
    """One nonce GET per client_id inside one serving app (the issuer clears its cache when serving
    stops): the status of each, and the number of pending entries right after it."""

    async def call() -> list[tuple[int, int]]:
        results: list[tuple[int, int]] = []
        async with fixture.app.test_app() as test_app:
            for index, client_id in enumerate(client_ids):
                response = await test_app.test_client().get(
                    "/nonce",
                    query_string={
                        "client_id": client_id,
                        "state": f"state-{index}",
                        "code_challenge": "c",
                    }
                    | ({} if method is None else {"code_challenge_method": method}),
                    scope_base={"client": (CLIENT_ADDRESS, 50000)},
                )
                results.append((response.status_code, len(fixture.issuer.cacher.cache)))
        return results

    return asyncio.run(call())


def client_id_of(key: tokenauth.SSHSigningKey, /) -> str:
    return base64.urlsafe_b64encode(key.fingerprint.encode()).decode()


def test_nonce_get_refuses_unregistered_client() -> None:
    fixture = IssuerFixture()
    unregistered = client_id_of(paramiko.ECDSAKey.generate())
    assert nonce_requests(fixture, unregistered, "é", client_id_of(fixture.client_key)) == [
        (http.HTTPStatus.UNAUTHORIZED, 0),
        (http.HTTPStatus.BAD_REQUEST, 0),
        (http.HTTPStatus.OK, 1),
    ]


def test_nonce_get_purges_expired_entries() -> None:
    fixture = IssuerFixture(nonce_ttl=datetime.timedelta(seconds=-1))
    client_id = client_id_of(fixture.client_key)
    assert nonce_requests(fixture, client_id, client_id, client_id) == [(http.HTTPStatus.OK, 1)] * 3


@pytest.mark.parametrize("method", ["plain", "s256", "", None])
def test_nonce_get_requires_s256(method: str | None) -> None:
    fixture = IssuerFixture()
    assert nonce_requests(fixture, client_id_of(fixture.client_key), method=method) == [
        (http.HTTPStatus.BAD_REQUEST, 0)
    ]


def test_issuer_token_ttl() -> None:
    token, verified = run_exchange(IssuerFixture(token_ttl=datetime.timedelta(minutes=5)))
    assert token is not None
    assert token.exp is not None and token.iat is not None
    assert token.exp - token.iat == datetime.timedelta(minutes=5)
    assert verified


@pytest.mark.parametrize(
    ("token_ttl", "renewed"),
    [(datetime.timedelta(hours=1), False), (datetime.timedelta(seconds=20), True)],
    ids=["plenty-left", "inside-renew-margin"],
)
def test_client_renews_token_near_expiry(token_ttl: datetime.timedelta, renewed: bool) -> None:
    def twice(client: tokenauth.TokenClient, _: BridgeTransport, /) -> tuple[str | None, str | None]:
        # renew_before defaults to 30 seconds
        first, second = client.access_token, client.access_token
        return (None if first is None else str(first)), (None if second is None else str(second))

    first, second = with_issuer_client(IssuerFixture(token_ttl=token_ttl), twice)
    assert first is not None and second is not None
    assert (first != second) is renewed


def test_pkce_rfc7636_vector() -> None:
    # RFC 7636 appendix B
    pkce = tokenauth.TokenPKCE("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    assert pkce.verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
    assert not pkce.verify("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXl")
    fresh = tokenauth.TokenPKCE()
    assert "=" not in fresh.verifier + fresh.challenge
    assert tokenauth.TokenPKCE(fresh.challenge).verify(fresh.verifier)


class FakeAgent:
    """Stands in for paramiko.agent.Agent: offers the given keys and records close()."""

    created: typing.ClassVar[list[FakeAgent]] = []

    def __init__(self) -> None:
        self.closed = False
        FakeAgent.created.append(self)

    def get_keys(self) -> tuple[AgentLikeKey, ...]:
        return FAKE_AGENT_KEYS

    def close(self) -> None:
        self.closed = True


FAKE_AGENT_KEYS: typing.Final = (
    AgentLikeKey(paramiko.ECDSAKey.generate()),
    AgentLikeKey(paramiko.ECDSAKey.generate()),
)


def test_client_use_closes_unused_agent_connections(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(paramiko.agent, "Agent", FakeAgent)
    FakeAgent.created.clear()
    client = client_with_jwks([])
    first, second = FAKE_AGENT_KEYS

    assert not client.use("SHA256:missing")
    assert [agent.closed for agent in FakeAgent.created] == [True]
    assert client.private_key is None and client.client_id is None

    assert client.use(first.fingerprint)
    assert client.private_key is first
    assert [agent.closed for agent in FakeAgent.created] == [True, False]

    assert client.use(second.fingerprint)
    assert client.private_key is second
    assert [agent.closed for agent in FakeAgent.created] == [True, True, False]

    client.close()
    assert [agent.closed for agent in FakeAgent.created] == [True, True, True]
    assert client.private_key is None and client.fingerprint is None


def test_token_repr_hides_the_token() -> None:
    fixture = IssuerFixture()
    raw = fixture.token()
    token = tokenauth.Token(raw, fixture.signer.helper)
    assert str(token) == raw
    assert raw not in repr(token)
    assert raw.split(".")[2] not in repr(token)
    assert repr(token).startswith("Token(exp=") and "valid=True" in repr(token)


@pytest.mark.parametrize(
    ("ahead", "accepted"), [(10, True), (60, False)], ids=["inside-leeway", "beyond-leeway"]
)
def test_iat_leeway_for_clock_skew(ahead: int, accepted: bool) -> None:
    # a token issued by a clock that is `ahead` seconds in front of ours
    fixture = IssuerFixture()
    now = int(datetime.datetime.now(tz=datetime.UTC).timestamp())
    raw = fixture.signer.helper.sign(
        {"iat": now + ahead, "exp": now + ahead + 3600, "ipn": f"{CLIENT_ADDRESS}/32", "ses": "s"}
    )
    assert verify(raw, fixture.signer.helper.public_key()) is accepted
    assert tokenauth.Token(raw, fixture.signer.helper).valid is accepted


@pytest.mark.parametrize("ipn", ["not-a-network", "10.0.0.1/8", "", "999.0.0.0/8"])
def test_malformed_ipn_is_rejected(ipn: str) -> None:
    fixture = IssuerFixture()
    now = int(datetime.datetime.now(tz=datetime.UTC).timestamp())
    raw = fixture.signer.helper.sign({"iat": now, "exp": now + 3600, "ipn": ipn, "ses": "s"})
    token = tokenauth.Token(raw, fixture.signer.helper)
    assert token.claims is None
    assert token.ipn is None
    assert repr(token).startswith("Token(") and "valid=False" in repr(token)
    assert not verify(raw, fixture.signer.helper.public_key())


def test_nonce_is_256_bits() -> None:
    fixture = IssuerFixture()

    async def call() -> str:
        async with fixture.app.test_app() as test_app:
            response = await test_app.test_client().get(
                "/nonce",
                query_string={
                    "client_id": client_id_of(fixture.client_key),
                    "state": "state",
                    "code_challenge": "c",
                    "code_challenge_method": "S256",
                },
                scope_base={"client": (CLIENT_ADDRESS, 50000)},
            )
            return await response.get_data(as_text=True)

    nonce = json.loads(fixture.signer.helper.verify(asyncio.run(call())))["nonce"]
    assert len(base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4))) == 32


OPENSSH_DATA: typing.Final = pathlib.Path(__file__).parent / "data" / "openssh"
MLDSA44_ED25519: typing.Final = tokenauth.MLDSA44Ed25519Key


def ssh_string(value: bytes, /) -> bytes:
    return len(value).to_bytes(4) + value


def openssh_kat() -> dict[str, bytes]:
    """The composite-signatures test vector that OpenSSH's own unit tests check."""
    raw: dict[str, str] = json.loads((OPENSSH_DATA / "draft-ietf-lamps-pq-composite-sigs.json").read_text())
    return {name: base64.b64decode(value) for name, value in raw.items()}


def openssh_sshsig() -> tuple[tokenauth.MLDSA44Ed25519Key, bytes, bytes]:
    """OpenSSH's ssh-mldsa44-ed25519 sshsig fixture, as (key, the bytes OpenSSH signed, signature blob).
    The signed bytes are built as PROTOCOL.sshsig says."""
    lines = (OPENSSH_DATA / "sshsig-mldsa44-ed25519.sig").read_text().strip().splitlines()
    raw = base64.b64decode("".join(lines[1:-1]))
    assert raw[:6] == b"SSHSIG"
    fields = paramiko.Message(raw[6:])
    assert fields.get_int() == 1
    public, namespace, _reserved = fields.get_binary(), fields.get_binary(), fields.get_binary()
    hash_algorithm, signature = fields.get_text(), fields.get_binary()
    assert namespace == (OPENSSH_DATA / "sshsig-namespace").read_bytes()
    assert public == base64.b64decode((OPENSSH_DATA / "sshsig-mldsa44-ed25519.pub").read_text().split()[1])
    digest = hashlib.new(hash_algorithm, (OPENSSH_DATA / "sshsig-signed-data").read_bytes()).digest()
    signed = b"SSHSIG" + ssh_string(namespace) + ssh_string(b"") + ssh_string(hash_algorithm.encode())
    return tokenauth.MLDSA44Ed25519Key(public), signed + ssh_string(digest), signature


def test_mldsa44_ed25519_fingerprint_matches_openssh() -> None:
    keystore = tokenauth.TokenIssuerKeyStore()
    keystore.add((OPENSSH_DATA / "mldsa44_ed25519_1.pub").read_text())
    expected = (OPENSSH_DATA / "mldsa44_ed25519_1.fp").read_text().strip()
    assert isinstance(keystore.get(expected), tokenauth.MLDSA44Ed25519Key)


def test_mldsa44_ed25519_verifies_openssh_signatures() -> None:
    key, signed, signature = openssh_sshsig()
    assert key.verify_ssh_sig(signed, paramiko.Message(signature))

    kat = openssh_kat()
    kat_key = tokenauth.MLDSA44Ed25519Key(ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(kat["pk"]))
    kat_signature = ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(kat["s"])
    assert kat_key.verify_ssh_sig(kat["m"], paramiko.Message(kat_signature))


def flip(value: bytes, index: int, /) -> bytes:
    return value[:index] + bytes([value[index] ^ 1]) + value[index + 1 :]


@pytest.mark.parametrize(
    "case", ["other-data", "mldsa-half", "ed25519-half", "other-name", "short", "trailing-byte"]
)
def test_mldsa44_ed25519_rejects_bad_signatures(case: str) -> None:
    key, data, signature = openssh_sshsig()
    name, composite = MLDSA44_ED25519.ssh_strings(signature) or (b"", b"")
    extra = b""
    match case:
        case "other-data":
            data += b"x"
        case "mldsa-half":
            composite = flip(composite, 0)
        case "ed25519-half":
            composite = flip(composite, len(composite) - 1)
        case "other-name":
            name = b"ssh-ed25519"
        case "short":
            composite = composite[:-1]
        case "trailing-byte":
            extra = b"\x00"
        case _:
            raise AssertionError(case)
    assert not key.verify_ssh_sig(data, paramiko.Message(ssh_string(name) + ssh_string(composite) + extra))


@pytest.mark.parametrize(
    "blob",
    [
        ssh_string(b"ssh-ed25519") + ssh_string(bytes(1344)),
        ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(bytes(1343)),
        ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(bytes(1344)) + b"\x00",
        ssh_string(MLDSA44_ED25519.NAME.encode()),
    ],
    ids=["other-name", "short-key", "trailing-byte", "no-key"],
)
def test_keystore_rejects_malformed_mldsa44_ed25519_key(blob: bytes) -> None:
    with pytest.raises(ValueError):
        tokenauth.TokenIssuerKeyStore().add(f"{MLDSA44_ED25519.NAME} {base64.b64encode(blob).decode()}")


class MLDSA44Ed25519TestKey:
    """A ssh-mldsa44-ed25519 private key that signs as OpenSSH's ssh-mldsa-eddsa.c does."""

    def __init__(self, seed: bytes, /) -> None:
        """seed is the 32-byte ML-DSA seed then the 32-byte Ed25519 seed, OpenSSH's private key form."""
        self.mldsa: typing.Final = cryptography_mldsa.MLDSA44PrivateKey.from_seed_bytes(seed[:32])
        self.ed25519: typing.Final = cryptography_ed25519.Ed25519PrivateKey.from_private_bytes(seed[32:])
        public = self.mldsa.public_key().public_bytes_raw() + self.ed25519.public_key().public_bytes_raw()
        self.blob: typing.Final = ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(public)
        self.public: typing.Final = tokenauth.MLDSA44Ed25519Key(self.blob)

    def get_base64(self) -> str:
        return base64.b64encode(self.blob).decode()

    def sign_ssh_data(self, data: bytes, /) -> bytes:
        message = self.public.message(data)
        composite = self.mldsa.sign(message, MLDSA44_ED25519.LABEL) + self.ed25519.sign(message)
        return ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(composite)


class MLDSA44Ed25519Agent(paramiko.agent.AgentSSH):
    """Stands in for an OpenSSH 10.6 ssh-agent holding one ssh-mldsa44-ed25519 key: it answers the
    sign requests a real paramiko AgentKey sends, and records each request's data and flags."""

    def __init__(self, key: MLDSA44Ed25519TestKey, /) -> None:
        super().__init__()
        self.key: typing.Final = key
        self.requests: list[tuple[bytes, int]] = []

    def _send_message(self, msg: paramiko.Message, /) -> tuple[int, paramiko.Message]:
        request = paramiko.Message(msg.asbytes())
        assert request.get_byte() == paramiko.agent.cSSH2_AGENTC_SIGN_REQUEST
        blob, data, flags = request.get_binary(), request.get_binary(), request.get_int()
        assert blob == self.key.blob
        self.requests.append((data, flags))
        reply = paramiko.Message()
        reply.add_string(self.key.sign_ssh_data(data))
        return paramiko.agent.SSH2_AGENT_SIGN_RESPONSE, paramiko.Message(reply.asbytes())


def test_full_exchange_with_mldsa44_ed25519_agent_key() -> None:
    kat = openssh_kat()
    signer = MLDSA44Ed25519TestKey(kat["sk"])
    assert signer.blob == ssh_string(MLDSA44_ED25519.NAME.encode()) + ssh_string(kat["pk"])
    fixture = IssuerFixture()
    fixture.keystore.add(f"{MLDSA44_ED25519.NAME} {signer.get_base64()}")
    agent = MLDSA44Ed25519Agent(signer)
    agent_key = paramiko.agent.AgentKey(agent, signer.blob)
    assert agent_key.fingerprint == signer.public.fingerprint

    def exchange(
        client: tokenauth.TokenClient, transport: BridgeTransport, /
    ) -> tuple[tokenauth.Token | None, bool]:
        client.private_key = agent_key
        client.client_id = client_id_of(agent_key)
        token = client.access_token
        return token, token is not None and client.verify(token)

    token, verified = with_issuer_client(fixture, exchange)
    assert token is not None and token.valid and verified
    assert [flags for _data, flags in agent.requests] == [0]
