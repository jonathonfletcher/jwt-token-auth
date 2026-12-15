import collections.abc
import socket
import typing

import pytest

_LOCAL_FAMILIES: typing.Final = frozenset({socket.AF_UNIX})


class NetworkBlockedError(RuntimeError):
    """Raised when a test tries to open a network connection."""


class SocketGuard:
    """Refuse every non-local socket connection while a test runs.

    The asyncio event loop's self-pipe uses AF_UNIX socketpairs, so those stay allowed.
    """

    def __init__(self, monkeypatch: pytest.MonkeyPatch, /) -> None:
        self.monkeypatch: typing.Final = monkeypatch

    def install(self) -> None:
        original_connect: typing.Final = socket.socket.connect
        original_connect_ex: typing.Final = socket.socket.connect_ex

        def guarded_connect(sock: socket.socket, address: typing.Any, /) -> None:
            SocketGuard.check(sock)
            original_connect(sock, address)

        def guarded_connect_ex(sock: socket.socket, address: typing.Any, /) -> int:
            SocketGuard.check(sock)
            return original_connect_ex(sock, address)

        original_sendto: typing.Final = socket.socket.sendto

        def guarded_sendto(sock: socket.socket, *args: typing.Any) -> int:
            SocketGuard.check(sock)
            return original_sendto(sock, *args)

        def blocked_getaddrinfo(*args: typing.Any, **kwargs: typing.Any) -> typing.NoReturn:
            raise NetworkBlockedError("tests must not resolve names")

        self.monkeypatch.setattr(socket.socket, "connect", guarded_connect)
        self.monkeypatch.setattr(socket.socket, "connect_ex", guarded_connect_ex)
        self.monkeypatch.setattr(socket.socket, "sendto", guarded_sendto)
        self.monkeypatch.setattr(socket, "getaddrinfo", blocked_getaddrinfo)

    @staticmethod
    def check(sock: socket.socket, /) -> None:
        if sock.family not in _LOCAL_FAMILIES:
            raise NetworkBlockedError(f"tests must not reach the network ({sock.family!r})")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> collections.abc.Iterator[None]:
    SocketGuard(monkeypatch).install()
    yield
