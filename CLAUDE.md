# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

Post-Quantum Passkeys: an ERC-1271 WebAuthn signer for passkeys that sign with **ML-DSA-44** (FIPS 204) instead of P-256. It is the Safe passkey module (`../../safe-fndn/safe-modules/modules/passkey`) with the P-256 check swapped for the Fireblocks EVM ML-DSA-44 verifier (`../../fireblocks-labs/evm-ml-dsa-verifier`). The spec is [draft-vitap-ml-dsa-webauthn-04](https://datatracker.ietf.org/doc/draft-vitap-ml-dsa-webauthn/04/). The README explains the design, `prepare.py`, and the trust assumption on prepared keys.

## Rules

- **Simplest possible implementation.** Don't add features or optimizations without being asked.
- **Vendor all Solidity code**, including `forge-std` in `lib/`. No submodules, no npm, no remappings into the upstream repos.
- **Foundry only.** The upstream passkey module uses Hardhat; don't bring that tooling over.
- **Stay close to upstream.** `src/base/SignatureValidator.sol` and `src/libraries/ERC1271.sol` are verbatim. `src/libraries/WebAuthn.sol` differs from upstream only in the P-256 → ML-DSA swap and the RP ID and origin checks. `src/mldsa/`, `helpers/f1600_170.hex` and `prepare/` are verbatim Fireblocks code. Keep diffs minimal; check them with `diff ../../safe-fndn/safe-modules/modules/passkey/contracts/libraries/WebAuthn.sol src/libraries/WebAuthn.sol`. These files are excluded from `forge fmt` (see `foundry.toml`) so that formatting doesn't inflate the diff.
- **One full `WebAuthnSigner` contract per public key.** Don't introduce upstream's Proxy + Singleton pattern, even though deploying per key costs a lot of gas. Signers are created through `WebAuthnSignerFactory` (plain `CREATE2`, no proxies).

## Architecture

- `WebAuthnSigner` (ERC-1271, one per passkey) keeps all of its configuration in immutables, never in storage (ERC-4337 restricts storage access during validation):
  - the shared `IMLDSAVerifier`;
  - the address of a data contract holding the **prepared public key**. The constructor deploys the 20,545-byte `prepare.py` output as raw contract code, using the same 14-byte init stub as upstream's `DeployBase.deployDataContract`;
  - `_RP_ID_HASH = sha256(rpId)`, compared with `authenticatorData[:32]`;
  - `_ORIGIN_HASH = WebAuthn.hashOrigin(origin)`: a single word packing the first 30 bytes of the keccak-256 hash of `"origin":"<origin>"` with its length as a `uint16` in the low 2 bytes. That field must be a prefix of `clientDataFields`. A constructor origin of `"*"` gives 0, which means any origin is accepted;
  - `_AUTHENTICATOR_FLAGS`: the flags that must be set (a constructor argument; upstream hardcodes UV).
- `WebAuthnSignerFactory` (one per chain, with an immutable `VERIFIER`) creates signers with `CREATE2`, with `credentialIdHash` (keccak-256 of the raw credential ID) as the salt. A signer's address is therefore uniquely determined by its credential ID hash and constructor arguments; `getSigner` computes it, and `createSigner` is idempotent and only emits `Created(address indexed signer, bytes32 indexed credentialIdHash)` when it actually deploys. The credential ID hash isn't checked against the key, so anyone can create signers under any credential ID hash. Clients find a credential's signer by filtering the factory's `Created` logs, recomputing `getSigner` with the expected configuration, and calling `isValidSignature` with a fresh random challenge; the README describes the full procedure, including the non-canonical prepared key caveat.
- The RP ID and origin checks live in `WebAuthn.sol` (`checkRpIdHash`, `hashOrigin`, `checkOrigin`) so that other contracts can reuse them. `WebAuthnSigner._verifySignature` is a single call to `WebAuthn.verifySignature`.
- `WebAuthn.verifySignature` decodes `abi.encode(bytes authenticatorData, string clientDataFields, bytes signature)`, rebuilds `clientDataJSON` with the ERC-1271 hash as the challenge, checks the authenticator flags, the RP ID hash and the origin, and passes `authenticatorData || sha256(clientDataJSON)` **unhashed** to `MLDSA.verifySignature`. The verifier is pure ML-DSA with an empty context string.
- `MLDSA.verifySignature` (replacing upstream's `P256.sol`) does a `staticcall` to `MLDSA44Verifier.verify(pkBlob, message, sig)` and treats a revert as invalid.
- `MLDSA44Verifier` is shared, one per chain. Its constructor takes the address of the Keccak-f[1600] helper, which is raw runtime code deployed from `helpers/f1600_170.hex`. The verifier pins the helper by code hash, so the helper's bytes must never change. `deployMLDSA44Verifier` in `script/Deploy.s.sol` deploys both, and the tests use it.
- `script/Deploy.s.sol:DeployFactory` deploys the helper, verifier and factory through the standard CREATE2 proxy (`0x4e59…956C`) with salt `0x5afe`, skipping contracts that already exist. The canonical Sepolia addresses are in the README's Deployments section. They depend on the exact bytecode, including compiler metadata, so **any** change to the Solidity sources they're built from (even comments) or to the compiler settings changes them. Such a change needs a new deployment and a README update. `test/Deploy.t.sol` runs the script locally.
- Sepolia runs Glamsterdam, whose gas schedule forge's EVM doesn't implement: contract creation costs ~7× what `forge test` reports. Broadcast with `--skip-simulation`.
- The verifier cannot check on-chain that a prepared key was derived from a genuine, non-degenerate public key; see upstream `docs/SAFETY.md` §3. `WebAuthnSigner` checks only the size and the leading `0x00` byte.

## Build configuration

`foundry.toml` uses upstream's verifier settings: `solc 0.8.30`, `evm_version = "osaka"`, `via_ir = true`, `optimizer_runs = 10000`. Changing them changes the verifier's gas use, and its runtime is 24,252 bytes, just under the EIP-170 limit. The tests need no `ffi`. They read `test/fixtures/webauthn.json` and `helpers/f1600_170.hex` through `fs_permissions`.

## Commands

```bash
forge build
forge test
forge test --mt <testName> -vv              # single test (-vv shows console2 gas logs)
forge fmt                                   # forge fmt --check to verify
python3 test/fixtures/generate.py > test/fixtures/webauthn.json   # regenerate fixture (needs OpenSSL >= 3.5)
python3 prepare/prepare.py < pk.hex > prepared.hex                # 1312-byte pk -> 20,545-byte prepared key
```

The fixture generator derives a key from a fixed seed with `openssl genpkey -algorithm ML-DSA-44`, signs the WebAuthn message with `openssl pkeyutl -rawin` (deterministic), and builds the prepared key by importing `prepare/prepare.py`. Its output is deterministic.
