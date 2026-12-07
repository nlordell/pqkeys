# Post-Quantum Passkeys

This repository implements an ERC-1271 verifier for post-quantum passkeys, using the ML-DSA-44 algorithm.

It is the [Safe passkey module](https://github.com/safe-global/safe-modules/tree/main/modules/passkey) with the P-256 signature check replaced by an ML-DSA-44 (FIPS 204) check. The signature format follows [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/04/). ML-DSA-44 verification uses the [Fireblocks EVM ML-DSA verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier).

> **This is research code and it has not been audited.** The vendored ML-DSA-44 verifier has not been audited either.

## How it works

```
Safe / ERC-4337 account
  └─ WebAuthnSigner.isValidSignature(challenge, signature)  (one contract per passkey)
       └─ WebAuthn.verifySignature
            ├─ rebuild clientDataJSON with `challenge`
            ├─ check the authenticator flags, the RP ID hash and the origin
            └─ MLDSA44Verifier.verify(publicKey, authenticatorData || sha256(clientDataJSON), signature)
                 ├─ reads the prepared public key from the `publicKey` data contract
                 └─ calls the Keccak-f[1600] helper contract for SHAKE-256
```

- **`src/WebAuthnSigner.sol`**: an ERC-1271 signer for one passkey. Its constructor deploys the passkey's prepared public key (see [below](#preparepy-and-the-prepared-public-key)) as a data contract. It replaces upstream's `SafeWebAuthnSignerSingleton`, `SafeWebAuthnSignerProxy` and `SafeWebAuthnSignerFactory`. There is deliberately no proxy or factory: each passkey gets its own contract. On creation it emits `Created(bytes32 indexed credentialIdHash)`, where `credentialIdHash` is the keccak-256 hash of the raw credential ID, so the signer for a credential can be found from its logs. The credential ID hash comes with **no guarantee of correctness**: the contract doesn't check it against the public key, and it only helps locate a credential's signer. Anyone can deploy signers that emit the same credential ID hash, for example to clutter your lookups. So treat every signer found this way as a candidate: check its configuration, in particular that its prepared public key matches the credential's public key, and ignore the ones that don't.
- **`src/libraries/WebAuthn.sol`**: the upstream library with as few changes as possible. The signature's `r` and `s` became a single `bytes signature`. The signing message `authenticatorData || sha256(clientDataJSON)` is now passed to the verifier as is, where upstream hashed it again for ECDSA, because ML-DSA signs the raw message. The library also checks the RP ID and the origin, as described [below](#relying-party-checks), so other contracts can reuse those checks.
- **`src/libraries/MLDSA.sol`**: a small wrapper that takes the place of upstream's `P256.sol`. If the verifier reverts, the signature is treated as invalid.
- **`src/mldsa/`**: the Fireblocks verifier, unchanged. One `MLDSA44Verifier` and its Keccak helper (`helpers/f1600_170.hex`) are deployed once per chain and shared by every signer.

### Signature encoding

The `signature` passed to `isValidSignature` is `abi.encode(bytes authenticatorData, string clientDataFields, bytes signature)`:

- `authenticatorData`: taken from the WebAuthn assertion.
- `clientDataFields`: the part of `clientDataJSON` after the `"challenge":"…",` field, without the closing `}`. For example: `"origin":"https://safe.global","crossOrigin":false`.
- `signature`: the 2,420-byte ML-DSA-44 signature from the assertion.

### Relying party checks

`WebAuthn.verifySignature` takes the following, and checks them as the [WebAuthn assertion verification](https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion) steps require. `WebAuthnSigner` sets them as immutables at deployment.

- **RP ID** (for example `safe.global`): the first 32 bytes of `authenticatorData` must equal `SHA-256(rpId)`.
- **Origin** (for example `https://safe.global`), passed as the single word that `WebAuthn.hashOrigin` computes: the first 30 bytes of the keccak-256 hash of `"origin":"https://safe.global"`, followed by its length as a `uint16`. `clientDataFields` must start with exactly that string. Browsers always serialize the origin right after the challenge, so this is the prefix check that the spec's [limited verification algorithm](https://www.w3.org/TR/webauthn-3/#clientdatajson-verification) describes. Pass `*` to accept any origin. Browsers still only let origins that belong to the RP ID use the credential.
- **Authenticator flags**: the flags that must be set in `authenticatorData`, for example `0x05` for user presence (UP) and user verification (UV). Upstream only requires UV.

`crossOrigin`, `topOrigin`, the signature counter and extensions are not checked.

As upstream does, the contract rejects encodings longer than the standard ABI encoding, so a valid signature can't be padded to raise gas costs.

### Gas

| | Gas |
|---|---:|
| `isValidSignature` (valid signature) | ~1.24M |
| Deploying a `WebAuthnSigner` (execution only; the 20.5 KB of calldata costs extra) | ~4.75M |

## `prepare.py` and the prepared public key

`prepare/prepare.py` does all the work that depends only on the public key ahead of time, off-chain. Each verification then skips that work.

An ML-DSA-44 public key is 1,312 bytes: a 32-byte seed `ρ` and a vector `t1` of 4 polynomials. Verifying a signature (FIPS 204 Algorithm 3) needs three values derived from the key alone:

| Value | Computed as | Size |
|---|---|---:|
| `tr` | `SHAKE256(pk, 64)`, which goes into the message representative `μ` | 64 B |
| `t̂1` | `NTT(t1 · 2^13)`, the key's `t1` in the NTT domain | 4,096 B |
| `Â` | `ExpandA(ρ)`, a 4×4 matrix of polynomials made by rejection-sampling SHAKE-128 output, already in the NTT domain | 16,384 B |

Computing `Â` in the EVM is expensive. It means many SHAKE-128 permutations plus rejection sampling of 16 × 256 coefficients, and it would have to be redone on every verification. `prepare.py` computes all three values once and packs them into a 20,545-byte blob: `0x00 || tr || t̂1 || Â`. Every coefficient takes a 32-bit field, 8 to a 256-bit word, so the verifier can load them with `mload` and process them with SWAR arithmetic.

The blob is deployed as the code of a contract, not written to storage. Storage would cost 2,100 gas per cold 32-byte slot, while `EXTCODECOPY` costs a few gas per word. Upstream's gas breakdown puts loading the expanded key at about 5k gas per verification. The leading `0x00` byte is required: EIP-3541 forbids deployed code that starts with `0xEF`, and `0x00` (`STOP`) also means that calling the data contract does nothing.

The cost is about 4.1M gas of code deposit per key, paid once when the `WebAuthnSigner` is deployed.

```bash
# Input: the hex of the raw 1312-byte public key (the "pub" field of the passkey's COSE key).
# Output: the hex of the 20,545-byte prepared public key. Python 3 standard library only.
python3 prepare/prepare.py < pk.hex > prepared.hex
```

### The prepared key must come from a genuine public key

The verifier **cannot check on-chain** that a prepared key is `prepare.py`'s output for a real ML-DSA-44 public key. `WebAuthnSigner` checks only the blob's size and its leading `0x00` byte. Two things follow:

- **Always derive the prepared key yourself** from the 1,312-byte public key in the passkey's attestation. To audit an existing signer, run `prepare.py` again and compare the result with the code at `getConfiguration().publicKey`.
- **Degenerate keys can be forged by anyone.** A public key such as `t1 = 0` lets anyone produce valid signatures without a secret key. Proof of possession does not catch this. Keys that an authenticator generated from a random seed are not degenerate. Never add a signer for a public key whose origin you don't trust.

Upstream [`docs/SAFETY.md` §3](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/main/docs/SAFETY.md) covers this in detail.

## Development

This is a [Foundry](https://book.getfoundry.sh/) project. All Solidity dependencies, including `forge-std`, are vendored, so there are no submodules.

```bash
forge build
forge test
forge fmt --check
```

The tests use a real ML-DSA-44 WebAuthn assertion stored in `test/fixtures/webauthn.json`. Regenerate it with OpenSSL 3.5 or later:

```bash
python3 test/fixtures/generate.py > test/fixtures/webauthn.json
```

### Deployment

```bash
# Once per chain: the Keccak helper and the shared ML-DSA-44 verifier.
forge script script/Deploy.s.sol:DeployVerifier --rpc-url "$RPC_URL" --broadcast

# Once per passkey. ORIGIN=* accepts any origin; AUTHENTICATOR_FLAGS defaults to 0x05 (UP and UV).
VERIFIER=0x... PREPARED_PUBLIC_KEY=0x$(python3 prepare/prepare.py < pk.hex) \
CREDENTIAL_ID_HASH=$(cast keccak 0x<raw credential ID>) \
RP_ID=safe.global ORIGIN=https://safe.global \
    forge script script/Deploy.s.sol:DeploySigner --rpc-url "$RPC_URL" --broadcast
```

The contracts are compiled with `evm_version = "osaka"`, matching upstream. Check that the target chain supports it.

## Vendored code

| Path | Upstream | Commit | License |
|---|---|---|---|
| `src/base/`, `src/libraries/ERC1271.sol`, `src/libraries/WebAuthn.sol` (modified) | [safe-global/safe-modules](https://github.com/safe-global/safe-modules) `modules/passkey/contracts` | `a4f34f5` | LGPL-3.0-only |
| `src/mldsa/`, `helpers/f1600_170.hex`, `prepare/` | [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) | `cca262b` | MIT |
| `lib/forge-std` | [foundry-rs/forge-std](https://github.com/foundry-rs/forge-std) v1.9.6 | | MIT / Apache-2.0 |

## License

This project is licensed under the [GNU Lesser General Public License v3.0 only](LICENSE) (LGPL-3.0-only), the same license as the upstream Safe passkey module. The LGPL is a set of additional permissions on top of the [GNU General Public License v3.0](COPYING), which is included as well.

Vendored code keeps its upstream license, as shown in each file's SPDX header and in the table above. The Fireblocks ML-DSA-44 verifier is under the MIT license ([`src/mldsa/LICENSE`](src/mldsa/LICENSE)), and `forge-std` is under MIT/Apache-2.0 (`lib/forge-std`).
