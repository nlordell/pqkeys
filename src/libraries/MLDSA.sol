// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {IMLDSAVerifier} from "../mldsa/IMLDSAVerifier.sol";

/**
 * @title ML-DSA-44 Verification Library.
 * @dev Library for ML-DSA-44 (FIPS 204) signature verification with contracts that follow the
 * {IMLDSAVerifier} interface. This takes the place of the `P256` library in the upstream Safe
 * passkey module.
 */
library MLDSA {
    /**
     * @notice Verifies the ML-DSA-44 signature of a message.
     * @dev The verifier implements "pure" ML-DSA with an empty context string, meaning the message
     * is signed as is (without pre-hashing). Note that the verifier reverting is treated as an
     * invalid signature instead of bubbling up the revert.
     * @param verifier The ML-DSA-44 verifier.
     * @param publicKey The address of the prepared public key data contract.
     * @param message The signed message.
     * @param signature The 2420-byte ML-DSA-44 signature.
     * @return success A boolean indicating whether the signature is valid or not.
     */
    function verifySignature(IMLDSAVerifier verifier, address publicKey, bytes memory message, bytes calldata signature)
        internal
        view
        returns (bool success)
    {
        (bool ok, bytes memory result) =
            address(verifier).staticcall(abi.encodeCall(IMLDSAVerifier.verify, (publicKey, message, signature)));
        success = ok && result.length == 32 && abi.decode(result, (uint256)) == 1;
    }
}
