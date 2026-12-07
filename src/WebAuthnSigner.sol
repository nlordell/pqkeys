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
     * @notice The keccak-256 hash of the expected `"origin":"<origin>"` client data field, or 0 if
     * any origin is accepted.
     */
    bytes32 internal immutable _ORIGIN_HASH;

    /**
     * @notice The length of the expected `"origin":"<origin>"` client data field, or 0 if any origin
     * is accepted.
     */
    uint256 internal immutable _ORIGIN_LENGTH;

    /**
     * @notice The authenticator flags that must be set.
     */
    WebAuthn.AuthenticatorFlags internal immutable _AUTHENTICATOR_FLAGS;

    /**
     * @notice The prepared public key is not well-formed.
     */
    error InvalidPublicKey();

    /**
     * @notice Creates a new WebAuthn signer.
     * @dev The prepared public key **must** be the output of `prepare/prepare.py` on the
     * credential's 1312-byte ML-DSA-44 public key. This cannot be checked on-chain, see the README.
     * @param verifier The ML-DSA-44 verifier.
     * @param preparedPublicKey The prepared ML-DSA-44 public key of the WebAuthn credential.
     * @param rpId The relying party ID of the WebAuthn credential, for example `example.com`.
     * @param origin The origin that signatures must come from, for example `https://example.com`,
     * or `*` to accept any origin.
     * @param authenticatorFlags The authenticator flags that must be set, for example
     * {WebAuthn.USER_PRESENCE} and {WebAuthn.USER_VERIFICATION} (`0x05`).
     */
    constructor(
        IMLDSAVerifier verifier,
        bytes memory preparedPublicKey,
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
        if (keccak256(bytes(origin)) != keccak256("*")) {
            // Browsers serialize the client data JSON with the origin field right after the
            // challenge, so the client data fields must start with exactly this string. See
            // <https://www.w3.org/TR/webauthn-3/#clientdatajson-verification>.
            bytes memory originField = abi.encodePacked('"origin":"', origin, '"');
            _ORIGIN_HASH = keccak256(originField);
            _ORIGIN_LENGTH = originField.length;
        }
        _AUTHENTICATOR_FLAGS = authenticatorFlags;
    }

    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        WebAuthn.Signature calldata signatureStruct;
        (success, signatureStruct) = WebAuthn.castSignature(signature);
        if (success) {
            success = _checkRelyingParty(signatureStruct)
                && WebAuthn.verifySignature(message, signatureStruct, _AUTHENTICATOR_FLAGS, _VERIFIER, _PUBLIC_KEY);
        }
    }

    /**
     * @notice Checks that the WebAuthn assertion is for the expected relying party ID and origin.
     * @param signature The WebAuthn signature data.
     * @return success Whether the RP ID hash and the origin match.
     */
    function _checkRelyingParty(WebAuthn.Signature calldata signature) internal view returns (bool success) {
        success = bytes32(signature.authenticatorData[:32]) == _RP_ID_HASH;
        uint256 originLength = _ORIGIN_LENGTH;
        if (success && originLength != 0) {
            bytes calldata clientDataFields = bytes(signature.clientDataFields);
            success = clientDataFields.length >= originLength && keccak256(clientDataFields[:originLength]) == _ORIGIN_HASH;
        }
    }

    /**
     * @notice Returns the configuration used for signature validation.
     * @return verifier The ML-DSA-44 verifier.
     * @return publicKey The address of the prepared public key data contract.
     * @return rpIdHash The SHA-256 hash of the relying party ID.
     * @return originHash The keccak-256 hash of the expected `"origin":"<origin>"` client data
     * field, or 0 if any origin is accepted.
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
