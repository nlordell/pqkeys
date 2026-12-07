// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {MLDSA44Verifier} from "../src/mldsa/MLDSA44Verifier.sol";
import {WebAuthn} from "../src/libraries/WebAuthn.sol";
import {WebAuthnSignerFactory} from "../src/WebAuthnSignerFactory.sol";

/**
 * @notice Deploys the Keccak-f[1600] helper runtime (`helpers/f1600_170.hex`) and an ML-DSA-44
 * verifier that uses it. The verifier pins the helper by code hash.
 * @dev The 11-byte init stub is the one used by the upstream verifier's tests and deploy scripts:
 * `PUSH2 len; DUP1; PUSH2 0x000b; PUSH0; CODECOPY; PUSH0; RETURN`.
 */
function deployMLDSA44Verifier(bytes memory f1600Runtime) returns (MLDSA44Verifier verifier) {
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes memory initCode = abi.encodePacked(hex"61", uint16(f1600Runtime.length), hex"8061000b5f395ff3", f1600Runtime);
    address helper;
    // solhint-disable-next-line no-inline-assembly
    assembly ("memory-safe") {
        helper := create(0, add(initCode, 0x20), mload(initCode))
    }
    require(helper != address(0), "f1600 helper deployment failed");
    verifier = new MLDSA44Verifier(helper);
}

/**
 * @notice Deploys the shared ML-DSA-44 verifier and the signer factory, once per chain.
 *
 *     forge script script/Deploy.s.sol:DeployFactory --rpc-url "$RPC_URL" --broadcast
 */
contract DeployFactory is Script {
    function run() external returns (WebAuthnSignerFactory factory) {
        bytes memory runtime = vm.parseBytes(vm.readFile("helpers/f1600_170.hex"));
        vm.startBroadcast();
        MLDSA44Verifier verifier = deployMLDSA44Verifier(runtime);
        factory = new WebAuthnSignerFactory(verifier);
        vm.stopBroadcast();
        console2.log("MLDSA44Verifier", address(verifier));
        console2.log("WebAuthnSignerFactory", address(factory));
    }
}

/**
 * @notice Creates the WebAuthn signer for one credential with the factory.
 *
 *     FACTORY=0x... PREPARED_PUBLIC_KEY=0x$(python3 prepare/prepare.py < pk.hex) \
 *     CREDENTIAL_ID_HASH=$(cast keccak 0x<raw credential ID>) \
 *     RP_ID=example.com ORIGIN=https://example.com \
 *         forge script script/Deploy.s.sol:DeploySigner --rpc-url "$RPC_URL" --broadcast
 *
 * Set `ORIGIN=*` to accept any origin. `AUTHENTICATOR_FLAGS` defaults to `0x05`: user presence
 * and user verification.
 */
contract DeploySigner is Script {
    function run() external returns (address signer) {
        WebAuthnSignerFactory factory = WebAuthnSignerFactory(vm.envAddress("FACTORY"));
        bytes memory preparedPublicKey = vm.envBytes("PREPARED_PUBLIC_KEY");
        bytes32 credentialIdHash = vm.envBytes32("CREDENTIAL_ID_HASH");
        string memory rpId = vm.envString("RP_ID");
        string memory origin = vm.envString("ORIGIN");
        uint256 authenticatorFlags = vm.envOr("AUTHENTICATOR_FLAGS", uint256(0x05));
        require(authenticatorFlags <= 0xff, "AUTHENTICATOR_FLAGS must fit in one byte");
        // forge-lint: disable-next-line(unsafe-typecast)
        WebAuthn.AuthenticatorFlags flags = WebAuthn.AuthenticatorFlags.wrap(bytes1(uint8(authenticatorFlags)));
        vm.startBroadcast();
        signer = factory.createSigner(preparedPublicKey, credentialIdHash, rpId, origin, flags);
        vm.stopBroadcast();
        console2.log("WebAuthnSigner", address(signer));
    }
}
