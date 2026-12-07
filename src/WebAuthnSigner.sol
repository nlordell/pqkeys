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
     * @notice The prepared public key is not well-formed.
     */
    error InvalidPublicKey();

    /**
     * @notice Creates a new WebAuthn signer.
     * @dev The prepared public key **must** be the output of `prepare/prepare.py` on the
     * credential's 1312-byte ML-DSA-44 public key. This cannot be checked on-chain, see the README.
     * @param verifier The ML-DSA-44 verifier.
     * @param preparedPublicKey The prepared ML-DSA-44 public key of the WebAuthn credential.
     */
    constructor(IMLDSAVerifier verifier, bytes memory preparedPublicKey) {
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
    }

    /**
     * @inheritdoc SignatureValidator
     */
    function _verifySignature(bytes32 message, bytes calldata signature) internal view virtual override returns (bool success) {
        success = WebAuthn.verifySignature(message, signature, WebAuthn.USER_VERIFICATION, _VERIFIER, _PUBLIC_KEY);
    }

    /**
     * @notice Returns the ML-DSA-44 verifier and the address of the prepared public key data
     * contract used for signature validation.
     * @return verifier The ML-DSA-44 verifier.
     * @return publicKey The address of the prepared public key data contract.
     */
    function getConfiguration() public view returns (IMLDSAVerifier verifier, address publicKey) {
        verifier = _VERIFIER;
        publicKey = _PUBLIC_KEY;
    }
}
