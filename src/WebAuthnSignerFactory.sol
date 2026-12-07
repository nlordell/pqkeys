// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IMLDSAVerifier} from "./mldsa/IMLDSAVerifier.sol";
import {WebAuthn} from "./libraries/WebAuthn.sol";
import {WebAuthnSigner} from "./WebAuthnSigner.sol";

/**
 * @title WebAuthn Signer Factory
 * @dev A factory contract for creating {WebAuthnSigner}s with `CREATE2`. A signer's address is
 * uniquely determined by its credential ID hash (used as the salt) and its configuration, so for a
 * given credential and configuration there is exactly one signer address, and it can be computed
 * with {getSigner}. All signers created by a factory use the same ML-DSA-44 verifier.
 *
 * This takes the place of the upstream Safe passkey module's `SafeWebAuthnSignerFactory`.
 */
contract WebAuthnSignerFactory {
    /**
     * @notice The ML-DSA-44 verifier used by all signers created by this factory.
     */
    IMLDSAVerifier public immutable VERIFIER;

    /**
     * @notice Emitted when a new signer is created.
     * @dev The credential ID hash is supplied by whoever creates the signer, and is not checked
     * against the public key: it only helps to locate the signers for a credential. See the README
     * for how to find the signer for a credential.
     * @param signer The signer address.
     * @param credentialIdHash The keccak-256 hash of the raw WebAuthn credential ID.
     */
    event Created(address indexed signer, bytes32 indexed credentialIdHash);

    /**
     * @notice Creates a new WebAuthn signer factory.
     * @param verifier The ML-DSA-44 verifier used by all signers created by this factory.
     */
    constructor(IMLDSAVerifier verifier) {
        VERIFIER = verifier;
    }

    /**
     * @notice Gets the unique signer address for the specified credential and configuration.
     * @dev The signer is not guaranteed to be created yet. See {WebAuthnSigner} for the parameters.
     * @param preparedPublicKey The prepared ML-DSA-44 public key of the WebAuthn credential.
     * @param credentialIdHash The keccak-256 hash of the raw WebAuthn credential ID.
     * @param rpId The relying party ID.
     * @param origin The origin that signatures must come from, or `*` to accept any origin.
     * @param authenticatorFlags The authenticator flags that must be set.
     * @return signer The signer address.
     */
    function getSigner(
        bytes calldata preparedPublicKey,
        bytes32 credentialIdHash,
        string calldata rpId,
        string calldata origin,
        WebAuthn.AuthenticatorFlags authenticatorFlags
    ) public view returns (address signer) {
        bytes32 codeHash = keccak256(
            abi.encodePacked(type(WebAuthnSigner).creationCode, abi.encode(VERIFIER, preparedPublicKey, rpId, origin, authenticatorFlags))
        );
        signer = address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), credentialIdHash, codeHash)))));
    }

    /**
     * @notice Creates the unique signer for the specified credential and configuration.
     * @dev Does not revert if the signer already exists, and only emits {Created} when the signer
     * is actually created. See {WebAuthnSigner} for the parameters.
     * @param preparedPublicKey The prepared ML-DSA-44 public key of the WebAuthn credential.
     * @param credentialIdHash The keccak-256 hash of the raw WebAuthn credential ID.
     * @param rpId The relying party ID.
     * @param origin The origin that signatures must come from, or `*` to accept any origin.
     * @param authenticatorFlags The authenticator flags that must be set.
     * @return signer The signer address.
     */
    function createSigner(
        bytes calldata preparedPublicKey,
        bytes32 credentialIdHash,
        string calldata rpId,
        string calldata origin,
        WebAuthn.AuthenticatorFlags authenticatorFlags
    ) external returns (address signer) {
        signer = getSigner(preparedPublicKey, credentialIdHash, rpId, origin, authenticatorFlags);

        if (signer.code.length == 0) {
            WebAuthnSigner created =
                new WebAuthnSigner{salt: credentialIdHash}(VERIFIER, preparedPublicKey, rpId, origin, authenticatorFlags);
            assert(address(created) == signer);
            emit Created(signer, credentialIdHash);
        }
    }
}
