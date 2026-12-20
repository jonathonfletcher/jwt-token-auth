# Example Authorization Token via SSH Agent


## Introduction

Example of a candidate approach for API keys. This approach:

1. Uses ssh keys (via the ssh-agent) on clients to provide identity. The ssh-agent is tasked with ssh key operations - this code never touches the client's private ssh key.

2. Does not centralize any private client key. Users can make their own ssh keys and submit the public key only for identification / usage.

3. Issues a signed JWT token with issue and expirataion times, and as the ip network that the key is valid for.

    - end-users can have a shorter validity and a single address network.

    - internal users can have a longer validty and the internal subnet.

4. Implementation uses standard python SSH / JOSE / JWT / JWK constructs and packages.

5. Verification requires only the issuer public key and a token provided (and signed) by the issuer. The issuer is not required to be available in order to verify an issued token.

5. Auth exchange is based on OAUTH, with client_id and PKCE, but with only two counterparties - the client and the issuer.


## Requirements

1. SSH Agent running on the client, with the required key added.
2. Issuer routes availabe to the client

## Token Issue

```python
tc = TokenClient(logger=logger)
if tc.use("SHA256:<HASH>"):
    token = tc.access_token
```

`tc.close()` forgets the key and closes its ssh-agent connection (the next `use()` does too). `TokenClient(transport=...)` takes any `TokenTransport` in place of the default urllib one.

To try it, run `issuer.py`, then `client.py SHA256:<fingerprint>` with the fingerprint of an ssh-agent key listed in `clientkeys.txt` (`ssh-add -l -E sha256` lists them).

### Token Issue Internals

1. Client GETs a nonce from the issuer, also providing the client_id (the public ssh key hash), and also a state + PKCE challenge as part of the request.

2. Issuer responses with a nonce (32 bytes of random data) and the state provided by the client, all signed with the Issuer's private key.

3. Client verifies the signed response from the Issue via the Issuer's public key.

3. Client uses ssh agent to sign the nonce.

4. Client POSTS the signed nonce data, the client_id, the state + PKCE verifier.

5. Issuer checks the nonce is still pending (one attempt, within `nonce_ttl`, 60 seconds by default) and that the client_id matches the GET, then verifies the PKCE verifier and the signature on the signed data.

6. Issuer generates claim for the client (a dictionary) with timestamps and network, signs this with the Issuer's private key, and issues the result as a token to the client.

7. Client uses the provided token in the `Authorization: Bearer <token>` http header.


## Token Usage

### Client:
```python
if token.valid:
    headers={'Authorization': f"Bearer {token!s}"
```

### Server:

```python
if await TokenVerifier.verify_token(token, client_ip, issuer_public_key):
```

`issuer_public_key` is an `ECKey` or the issuer's public JWK as a dict (one entry from `/jwks`).


## Discussion

### Issuer

1. Provides five routes:

 - GET `.well-known/tokenauth.json`

    provides a json payload with information on the `/nonce` / `/jwks` / `/verify` routes.

 - GET `/nonce`

    initial nonce generation and private storage of the nonce, PKCE challenge, and client_id. a client_id whose key is not in the issuer's keystore gets 401; expired entries are dropped first.

 - POST `/nonce`

    verification of client's data (signature, PKCE, etc). token issue, valid for `token_ttl` (12 hours by default).

 - GET `/jwks`

    covenience function to provide Issuers public key, useful if it isn't stored on the client (or server).

 - GET `/verify`

    convenience function for a client to check if their token is valid. a simple wrapper around `TokenVerifier.verify_token` where the client provides the token via the `Authorization: Bearer <token>` header; any other scheme gets 401.

2. Issuer private key can be generated at run-time (means all tokens are invalidated asof when a Server read the updated public key via the `/jwks` route). Or stored in an Issuer config. `TokenClient` fetches `/jwks` again when none of its keys verifies, so a running client picks up a new issuer key. `TokenClient.access_token` fetches a new token when the current one expires within `renew_before` (30 seconds by default).

3. Client public key fingerprints can be stored in a configuration.

    `clientkeys.txt` holds one `<key type> <base64 key> [comment]` line per client (no authorized_keys options, comments or blank lines). Any key type paramiko reads works, and so does `ssh-mldsa44-ed25519`, the hybrid post-quantum key OpenSSH 10.6 enabled. Paramiko cannot read that type, so `MLDSA44Ed25519Key` (in `tokenauth/sshkey.py`) verifies it, following OpenSSH 10.6p2's `ssh-mldsa-eddsa.c`. Supporting it does not require it: classical keys keep working. The client needs no change, because paramiko's agent keys pass a key type they do not know straight through to the agent. Holding such a key needs an OpenSSH 10.6 or later `ssh-agent`. Verifying one needs cryptography 48.0.0 or later, the first release whose standard wheels have ML-DSA (47.0.0 had it only with AWS-LC or BoringSSL), hence the floor in `requirements.txt`. The tests check this against OpenSSH's own fixtures (`tests/data/openssh/`), but not yet against a running 10.6 agent.

4. Issuer public key can be requested from the Issuer or stored in a configuration.

5. Issuer can produce a token outside of the client verification with:
    ```python
    network_access_token = await issuer.generate_access_token(
        datetime.timedelta(days=7), ipaddress.ip_network("10.0.0.0/16")
    )
    ```


## Development

Tokens are ES256 (P-256) JWS, signed and verified with PyJWT. A stored issuer key (`signingkey.txt`, gitignored) is a PEM EC P-256 private key.

```sh
python3.14 -m venv --system-site-packages python3.14-env
python3.14-env/bin/python -m pip install -e '.[dev]'
make check
```

`make check` runs pytest, `ruff check`, `ruff format --check` and pyright (strict). Tests run the issuer in-process and never reach the network.
