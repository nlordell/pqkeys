// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {DeployFactory} from "../script/Deploy.s.sol";
import {ERC1271} from "../src/libraries/ERC1271.sol";
import {WebAuthn} from "../src/libraries/WebAuthn.sol";
import {WebAuthnSigner} from "../src/WebAuthnSigner.sol";
import {WebAuthnSignerFactory} from "../src/WebAuthnSignerFactory.sol";

contract DeployTest is Test {
    function test_DeployFactory() public {
        DeployFactory script = new DeployFactory();
        (address helper, address verifier, address factory) = script.run();

        assertEq(address(WebAuthnSignerFactory(factory).VERIFIER()), verifier);
        assertGt(helper.code.length, 0);
        assertGt(verifier.code.length, 0);

        // Re-running the script deploys nothing new, and returns the same addresses.
        (address helper2, address verifier2, address factory2) = script.run();
        assertEq(helper2, helper);
        assertEq(verifier2, verifier);
        assertEq(factory2, factory);

        // A signer created by the deployed factory verifies the fixture's assertion.
        string memory fixture = vm.readFile("test/fixtures/webauthn.json");
        address signer = WebAuthnSignerFactory(factory)
            .createSigner(
                vm.parseJsonBytes(fixture, ".preparedPublicKey"),
                keccak256("credential ID"),
                vm.parseJsonString(fixture, ".rpId"),
                vm.parseJsonString(fixture, ".origin"),
                WebAuthn.AuthenticatorFlags.wrap(0x05)
            );
        bytes memory signature = abi.encode(
            vm.parseJsonBytes(fixture, ".authenticatorData"),
            vm.parseJsonString(fixture, ".clientDataFields"),
            vm.parseJsonBytes(fixture, ".signature")
        );
        assertEq(WebAuthnSigner(signer).isValidSignature(vm.parseJsonBytes32(fixture, ".challenge"), signature), ERC1271.MAGIC_VALUE);
    }
}
