// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {SignatureValidator} from "./base/SignatureValidator.sol";
import {IMLDSAVerifier} from "./mldsa/IMLDSAVerifier.sol";
import {WebAuthn} from "./libraries/WebAuthn.sol";

/**
 * @title WebAuthn Signer
 * @dev An ERC-1271 signature validator for a single ML-DSA-44 WebAuthn credential. One signer is
 * deployed per credential. On construction, it deploys the credential's prepared public key (the
 * output of `prepare/prepare.py`) as a data contract, which the shared {IMLDSAVerifier} reads from
 * when verifying signatures.
 *
 * In addition to the signature itself, the signer checks the parts of the WebAuthn assertion that
 * identify the relying party (see <https://www.w3.org/TR/webauthn-3/#sctn-verifying-assertion>):
 * - the RP ID hash in the authenticator data;
 * - the origin in the client data JSON, unless the signer accepts any origin;
 * - the required authenticator flags (user presence and/or user verification).
 *
 * This takes the place of the upstream Safe passkey module's `SafeWebAuthnSignerSingleton`,
 * `SafeWebAuthnSignerProxy` and `SafeWebAuthnSignerFactory` contracts.
 */
contract WebAuthnSigner is SignatureValidator {
    /**
     * @notice The size of a prepared ML-DSA-44 public key: a leading 0x00 byte (so the deployed code
     * starts with `STOP` and does not start with 0xEF, see EIP-3541) followed by the 20,544-byte
     * expanded public key.
     */
    uint256 public constant PREPARED_PUBLIC_KEY_SIZE = 20545;

    /**
     * @notice The ML-DSA-44 verifier.
     */
    IMLDSAVerifier internal immutable _VERIFIER;

    /**
     * @notice The address of the data contract holding the prepared ML-DSA-44 public key of the
     * WebAuthn credential.
     */
    address internal immutable _PUBLIC_KEY;

    /**
     * @notice The SHA-256 hash of the relying party ID, as found in the authenticator data.
     */
    bytes32 internal immutable _RP_ID_HASH;

    /**
     * @notice The expected origin hash, as computed by {WebAuthn.hashOrigin}, or 0 if any origin is
     * accepted.
     */
    bytes32 internal immutable _ORIGIN_HASH;

    /**
     * @notice The authenticator flags that must be set.
     */
    WebAuthn.AuthenticatorFlags internal immutable _AUTHENTICATOR_FLAGS;

    /**
     * @notice The prepared public key is not well-formed.
     */
    error InvalidPublicKey();

    /**
     * @notice Emitted when a WebAuthn signer is created.
     * @dev The credential ID hash is supplied by whoever deploys the signer, and there is **no
     * guarantee that it is correct**: it is not checked against the public key. It only helps to
     * locate the signer for a credential. Anyone can deploy signers that emit the same credential
     * ID hash, for example to clutter the results of a lookup. Before using a signer found this
     * way, check its configuration, in particular that its prepared public key matches the
     * credential's public key, and ignore signers that don't match.
     * @param credentialIdHash The keccak-256 hash of the raw WebAuthn credential ID.
     */
    event Created(bytes32 indexed credentialIdHash);

    /**
     * @notice Creates a new WebAuthn signer.
     * @dev The prepared public key **must** be the output of `prepare/prepare.py` on the
     * credential's 1312-byte ML-DSA-44 public key. This cannot be checked on-chain, see the README.
     * @param verifier The ML-DSA-44 verifier.
     * @param preparedPublicKey The prepared ML-DSA-44 public key of the WebAuthn credential.
     * @param credentialIdHash The keccak-256 hash of the raw WebAuthn credential ID. It is only
     * emitted in the {Created} event to help locate the signer, and is not checked; see {Created}.
     * @param rpId The relying party ID of the WebAuthn credential, for example `example.com`.
     * @param origin The origin that signatures must come from, for example `https://example.com`,
     * or `*` to accept any origin.
     * @param authenticatorFlags The authenticator flags that must be set, for example
     * {WebAuthn.USER_PRESENCE} and {WebAuthn.USER_VERIFICATION} (`0x05`).
     */
    constructor(
        IMLDSAVerifier verifier,
        bytes memory preparedPublicKey,
        bytes32 credentialIdHash,
        string memory rpId,
        string memory origin,
        WebAuthn.AuthenticatorFlags authenticatorFlags
    ) {
        if (preparedPublicKey.length != PREPARED_PUBLIC_KEY_SIZE || preparedPublicKey[0] != 0x00) {
            revert InvalidPublicKey();
        }

        // Deploy the prepared public key verbatim as contract code. The init code is the 14-byte
        // stub `PUSH2 len; PUSH1 0x0e; PUSH1 0x00; CODECOPY; PUSH2 len; PUSH1 0x00; RETURN`
        // followed by the data.
        bytes memory initCode = abi.encodePacked(
            hex"61",
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16(PREPARED_PUBLIC_KEY_SIZE),
            hex"600e60003961",
            // forge-lint: disable-next-line(unsafe-typecast)
            uint16(PREPARED_PUBLIC_KEY_SIZE),
            hex"6000f3",
            preparedPublicKey
        );
        address publicKey;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            publicKey := create(0, add(initCode, 0x20), mload(initCode))
        }
        if (publicKey == address(0)) {
            revert InvalidPublicKey();
        }

        _VERIFIER = verifier;
        _PUBLIC_KEY = publicKey;
        _RP_ID_HASH = sha256(bytes(rpId));
        _ORIGIN_HASH = WebAuthn.hashOrigin(origin);
        _AUTHENTICATOR_FLAGS = authenticatorFlags;

        emit Created(credentialIdHash);
    }

    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        success = WebAuthn.verifySignature(message, signature, _AUTHENTICATOR_FLAGS, _RP_ID_HASH, _ORIGIN_HASH, _VERIFIER, _PUBLIC_KEY);
    }

    /**
     * @notice Returns the configuration used for signature validation.
     * @return verifier The ML-DSA-44 verifier.
     * @return publicKey The address of the prepared public key data contract.
     * @return rpIdHash The SHA-256 hash of the relying party ID.
     * @return originHash The expected origin hash, as computed by {WebAuthn.hashOrigin}, or 0 if
     * any origin is accepted.
     * @return authenticatorFlags The authenticator flags that must be set.
     */
    function getConfiguration()
        public
        view
        returns (
            IMLDSAVerifier verifier,
            address publicKey,
            bytes32 rpIdHash,
            bytes32 originHash,
            WebAuthn.AuthenticatorFlags authenticatorFlags
        )
    {
        verifier = _VERIFIER;
        publicKey = _PUBLIC_KEY;
        rpIdHash = _RP_ID_HASH;
        originHash = _ORIGIN_HASH;
        authenticatorFlags = _AUTHENTICATOR_FLAGS;
    }
}
