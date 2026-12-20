# OpenSSH test fixtures

Copied unchanged from openssh-portable tag `V_10_6_P2`
(commit d449e662b6b8b8cb20e852d8084c269af1c5e8f1), `regress/unittests/`.
OpenSSH made these files, so they test this package against OpenSSH itself,
not against our own reading of the draft.

| here | upstream |
|---|---|
| `draft-ietf-lamps-pq-composite-sigs.json` | `crypto/testdata/draft-ietf-lamps-pq-composite-sigs.json` |
| `mldsa44_ed25519_1.pub`, `mldsa44_ed25519_1.fp` | `sshkey/testdata/` (same names) |
| `sshsig-mldsa44-ed25519.pub`, `sshsig-mldsa44-ed25519.sig` | `sshsig/testdata/mldsa44-ed25519.pub`, `.sig` |
| `sshsig-namespace`, `sshsig-signed-data` | `sshsig/testdata/namespace`, `signed-data` |

There are no private keys here. The JSON's `sk` is the published test seed of
the composite-signatures draft.
