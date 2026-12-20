"""ssh-mldsa44-ed25519 public keys, the hybrid post-quantum ssh signature that OpenSSH 10.6 enabled.

Paramiko has no ML-DSA support, so the issuer verifies these signatures itself. The format is
draft-ietf-sshm-composite-sigs, as OpenSSH 10.6p2 implements it in ssh-mldsa-eddsa.c.
"""

import base64
import hashlib
import typing

import cryptography.exceptions
import cryptography.hazmat.primitives.asymmetric.ed25519 as cryptography_ed25519
import cryptography.hazmat.primitives.asymmetric.mldsa as cryptography_mldsa
import paramiko


class MLDSA44Ed25519Key:
    """A ssh-mldsa44-ed25519 public key: an ML-DSA-44 key and an Ed25519 key, both of which must
    verify every signature."""

    NAME: typing.Final = "ssh-mldsa44-ed25519"
    PREFIX: typing.Final = b"CompositeAlgorithmSignatures2025"
    LABEL: typing.Final = b"COMPSIG-MLDSA44-Ed25519-SHA512"
    MLDSA_PUBLIC_SIZE: typing.Final = 1312
    MLDSA_SIGNATURE_SIZE: typing.Final = 2420
    ED25519_PUBLIC_SIZE: typing.Final = 32
    ED25519_SIGNATURE_SIZE: typing.Final = 64

    def __init__(self, blob: bytes, /) -> None:
        """blob is the ssh wire form of the key, the base64 field of an authorized_keys line.
        Raises ValueError if it is not a ssh-mldsa44-ed25519 key, and
        cryptography.exceptions.UnsupportedAlgorithm if cryptography's backend lacks ML-DSA."""
        fields: typing.Final = self.ssh_strings(blob)
        if fields is None or fields[0] != self.NAME.encode():
            raise ValueError(f"not a {self.NAME} key")
        public: typing.Final = fields[1]
        if len(public) != self.MLDSA_PUBLIC_SIZE + self.ED25519_PUBLIC_SIZE:
            raise ValueError(f"{self.NAME} key is {len(public)} bytes")
        self.blob: typing.Final = blob
        self.mldsa: typing.Final = cryptography_mldsa.MLDSA44PublicKey.from_public_bytes(
            public[: self.MLDSA_PUBLIC_SIZE]
        )
        self.ed25519: typing.Final = cryptography_ed25519.Ed25519PublicKey.from_public_bytes(
            public[self.MLDSA_PUBLIC_SIZE :]
        )

    @staticmethod
    def ssh_strings(data: bytes, /) -> tuple[bytes, bytes] | None:
        """The two ssh strings (RFC 4251 section 5) that data holds, or None if it holds anything else."""
        fields: list[bytes] = []
        rest = data
        for _ in range(2):
            if len(rest) < 4:
                return None
            size = int.from_bytes(rest[:4])
            if len(rest) < 4 + size:
                return None
            fields.append(rest[4 : 4 + size])
            rest = rest[4 + size :]
        if rest:
            return None
        return fields[0], fields[1]

    @property
    def fingerprint(self) -> str:
        """The OpenSSH SHA256 fingerprint, the same form paramiko gives other keys."""
        return "SHA256:" + base64.b64encode(hashlib.sha256(self.blob).digest()).decode().rstrip("=")

    def get_name(self) -> str:
        return self.NAME

    def message(self, data: bytes, /) -> bytes:
        """M', what each half of the signature signs. OpenSSH uses an empty composite context."""
        return self.PREFIX + self.LABEL + b"\x00" + hashlib.sha512(data).digest()

    def verify_ssh_sig(self, data: bytes, msg: paramiko.Message, /) -> bool:
        """Whether msg, a ssh signature blob, is this key's signature of data."""
        fields: typing.Final = self.ssh_strings(msg.asbytes())
        if fields is None or fields[0] != self.NAME.encode():
            return False
        signature: typing.Final = fields[1]
        if len(signature) != self.MLDSA_SIGNATURE_SIZE + self.ED25519_SIGNATURE_SIZE:
            return False
        message: typing.Final = self.message(data)
        try:
            self.mldsa.verify(signature[: self.MLDSA_SIGNATURE_SIZE], message, self.LABEL)
            self.ed25519.verify(signature[self.MLDSA_SIGNATURE_SIZE :], message)
        except cryptography.exceptions.InvalidSignature:
            return False
        return True
