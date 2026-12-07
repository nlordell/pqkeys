# Post-Quantum Passkeys

This repository implements an ERC-1271 verifier for post-quantum passkeys, using the ML-DSA-44 algorithm.

It is the [Safe passkey module](https://github.com/safe-global/safe-modules/tree/main/modules/passkey) with the P-256 signature check replaced by an ML-DSA-44 (FIPS 204) check. The signature format follows [draft-vitap-ml-dsa-webauthn](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/04/). ML-DSA-44 verification uses the [Fireblocks EVM ML-DSA verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier).

> **This is research code and it has not been audited.** The vendored ML-DSA-44 verifier has not been audited either.

## Deployments

The canonical contracts are deployed with `CREATE2` through the standard deterministic deployment proxy ([`0x4e59b448…956C`](https://github.com/Arachnid/deterministic-deployment-proxy)), with the salt `0x5afe`. Their addresses depend only on their bytecode, so the same addresses can be reproduced on any chain that has the proxy, by anyone, with `script/Deploy.s.sol:DeployFactory` (see [Deployment](#deployment)).

| Contract | Address | Sepolia |
|---|---|---|
| Keccak-f[1600] helper | `0x7951DBD4063205e57da495ef47FC26cA72FC9101` | [Etherscan](https://sepolia.etherscan.io/address/0x7951DBD4063205e57da495ef47FC26cA72FC9101#code) |
| `MLDSA44Verifier` | `0x5346ccc0711D8cf30516A6708a4135E565eb1C57` | [Etherscan](https://sepolia.etherscan.io/address/0x5346ccc0711D8cf30516A6708a4135E565eb1C57#code), [Sourcify](https://repo.sourcify.dev/11155111/0x5346ccc0711D8cf30516A6708a4135E565eb1C57) |
| `WebAuthnSignerFactory` | `0x3F63A14E774e8130113f4aB72D6742D799dbfE64` | [Etherscan](https://sepolia.etherscan.io/address/0x3F63A14E774e8130113f4aB72D6742D799dbfE64#code), [Sourcify](https://repo.sourcify.dev/11155111/0x3F63A14E774e8130113f4aB72D6742D799dbfE64) |

The verifier and the factory are source-verified on Etherscan and Sourcify. The Keccak helper is raw bytecode with no Solidity source, so it can't be source-verified. Its code is exactly `helpers/f1600_170.hex`, with code hash `0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b`, and the verifier checks that hash on every call.

The addresses change whenever the contracts' bytecode changes, including changes to comments in the Solidity sources, because the compiler metadata is part of the bytecode. They were built from the sources as of commit `c967b41`.

## How it works

```
WebAuthnSignerFactory.createSigner(...)  (CREATE2, salt = credential ID hash)
  └─ WebAuthnSigner  (one contract per passkey and configuration)

Safe / ERC-4337 account
  └─ WebAuthnSigner.isValidSignature(challenge, signature)  (one contract per passkey)
       └─ WebAuthn.verifySignature
            ├─ rebuild clientDataJSON with `challenge`
            ├─ check the authenticator flags, the RP ID hash and the origin
            └─ MLDSA44Verifier.verify(publicKey, authenticatorData || sha256(clientDataJSON), signature)
                 ├─ reads the prepared public key from the `publicKey` data contract
                 └─ calls the Keccak-f[1600] helper contract for SHAKE-256
```

- **`src/WebAuthnSigner.sol`**: an ERC-1271 signer for one passkey. Its constructor deploys the passkey's prepared public key (see [below](#preparepy-and-the-prepared-public-key)) as a data contract. It replaces upstream's `SafeWebAuthnSignerSingleton` and `SafeWebAuthnSignerProxy`. There is deliberately no proxy: each passkey gets its own full contract.
- **`src/WebAuthnSignerFactory.sol`**: creates signers with `CREATE2`, using the credential ID hash as the salt, like upstream's `SafeWebAuthnSignerFactory`. A signer's address is therefore uniquely determined by its credential ID hash and its configuration (prepared public key, RP ID, origin and flags), and `getSigner` computes it. All signers from one factory share its verifier. On creation, the factory emits a `Created` event; see [below](#finding-a-signer-by-credential-id).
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

### Finding a signer by credential ID

On creation, the factory emits `Created(address indexed signer, bytes32 indexed credentialIdHash)`, where `credentialIdHash` is the keccak-256 hash of the raw credential ID. Whoever creates a signer chooses its credential ID hash, and nothing checks it against the public key. So anyone can create signers under your credential ID hash with other keys or configurations, for example to clutter your lookups. The checks below reject all of those, and leave exactly one signer for a given credential and configuration:

1. **Get an assertion.** Call `navigator.credentials.get` with a fresh random challenge, and compute `credentialIdHash = keccak256(rawId)`. Never use a challenge that could be a real operation hash, such as a Safe transaction hash, because any assertion is also a valid signature over its challenge.
2. **List candidates.** Filter the `Created` logs **of the factory's address** by `credentialIdHash`.
3. **Check each candidate's address.** Read the candidate's prepared public key (the code at `getConfiguration().publicKey`), and require `factory.getSigner(preparedPublicKey, credentialIdHash, rpId, origin, flags)` to equal the candidate's address, using the RP ID, origin and flags you expect. This proves that the candidate is a genuine `WebAuthnSigner` with that configuration and the factory's verifier.
4. **Check the prepared public key's coefficients.** Split the prepared public key from byte 65 on (after the leading `0x00` and the 64-byte `tr`) into 4-byte chunks. Each chunk, read as a big-endian integer, is one coefficient, and all of them must be below q = 8380417. Each coefficient could also be stored as a congruent, non-canonical value (≥ q). Such a prepared public key is a different blob, so it gets a different signer address, and it may still verify some of your signatures ([`docs/SAFETY.md` §3.1(4)](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/main/docs/SAFETY.md)). Without this check, someone could create a second signer for your key that passes every other check. If you kept the credential's public key from registration, you can instead require that the prepared public key equals `prepare.py`'s output for it.
5. **Check the signature.** `eth_call` `isValidSignature(challenge, abi.encode(authenticatorData, clientDataFields, signature))` on the candidate, and require `0x1626ba7e`. This proves that its prepared public key belongs to your credential.

### Gas

| | Gas |
|---|---:|
| `isValidSignature` (valid signature) | ~1.24M |
| `WebAuthnSignerFactory.createSigner` (execution only; the 20.5 KB of calldata costs extra) | ~4.80M |

These figures come from `forge test`, whose EVM doesn't implement the Glamsterdam gas schedule. Glamsterdam makes creating contracts much more expensive. On Sepolia, which runs Glamsterdam, creating a signer costs about **36.6M gas** (node estimate), and deploying the canonical contracts used 33.6M (Keccak helper), 37.3M (verifier) and 8.1M (factory) gas.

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

On chains that run Glamsterdam, such as Sepolia, pass `--skip-simulation`. Forge's own EVM doesn't implement the Glamsterdam gas schedule, so the gas limits from its simulation are far too low; with this flag, the node estimates them instead.

```bash
# Once per chain: the Keccak helper, the shared ML-DSA-44 verifier and the signer factory.
# Contracts that already exist at their canonical addresses are skipped.
forge script script/Deploy.s.sol:DeployFactory --rpc-url "$RPC_URL" --broadcast --skip-simulation

# Once per passkey. ORIGIN=* accepts any origin; AUTHENTICATOR_FLAGS defaults to 0x05 (UP and UV).
FACTORY=0x... PREPARED_PUBLIC_KEY=0x$(python3 prepare/prepare.py < pk.hex) \
CREDENTIAL_ID_HASH=$(cast keccak 0x<raw credential ID>) \
RP_ID=safe.global ORIGIN=https://safe.global \
    forge script script/Deploy.s.sol:DeploySigner --rpc-url "$RPC_URL" --broadcast --skip-simulation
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
