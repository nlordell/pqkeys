// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Script, console2} from "forge-std/Script.sol";
import {MLDSA44Verifier} from "../src/mldsa/MLDSA44Verifier.sol";
import {IMLDSAVerifier} from "../src/mldsa/IMLDSAVerifier.sol";
import {WebAuthnSigner} from "../src/WebAuthnSigner.sol";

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
 * @notice Deploys the shared ML-DSA-44 verifier, once per chain.
 *
 *     forge script script/Deploy.s.sol:DeployVerifier --rpc-url "$RPC_URL" --broadcast
 */
contract DeployVerifier is Script {
    function run() external returns (MLDSA44Verifier verifier) {
        bytes memory runtime = vm.parseBytes(vm.readFile("helpers/f1600_170.hex"));
        vm.startBroadcast();
        verifier = deployMLDSA44Verifier(runtime);
        vm.stopBroadcast();
        console2.log("MLDSA44Verifier", address(verifier));
    }
}

/**
 * @notice Deploys a WebAuthn signer for one credential.
 *
 *     VERIFIER=0x... PREPARED_PUBLIC_KEY=0x$(python3 prepare/prepare.py < pk.hex) \
 *         forge script script/Deploy.s.sol:DeploySigner --rpc-url "$RPC_URL" --broadcast
 */
contract DeploySigner is Script {
    function run() external returns (WebAuthnSigner signer) {
        IMLDSAVerifier verifier = IMLDSAVerifier(vm.envAddress("VERIFIER"));
        bytes memory preparedPublicKey = vm.envBytes("PREPARED_PUBLIC_KEY");
        vm.startBroadcast();
        signer = new WebAuthnSigner(verifier, preparedPublicKey);
        vm.stopBroadcast();
        console2.log("WebAuthnSigner", address(signer));
    }
}
