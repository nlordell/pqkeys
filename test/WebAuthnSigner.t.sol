// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {deployMLDSA44Verifier} from "../script/Deploy.s.sol";
import {IMLDSAVerifier} from "../src/mldsa/IMLDSAVerifier.sol";
import {ERC1271} from "../src/libraries/ERC1271.sol";
import {WebAuthnSigner} from "../src/WebAuthnSigner.sol";

contract WebAuthnSignerTest is Test {
    IMLDSAVerifier verifier;
    WebAuthnSigner signer;

    bytes preparedPublicKey;
    bytes32 challenge;
    bytes authenticatorData;
    string clientDataFields;
    bytes signature;

    function setUp() public {
        verifier = deployMLDSA44Verifier(vm.parseBytes(vm.readFile("helpers/f1600_170.hex")));

        string memory fixture = vm.readFile("test/fixtures/webauthn.json");
        preparedPublicKey = vm.parseJsonBytes(fixture, ".preparedPublicKey");
        challenge = vm.parseJsonBytes32(fixture, ".challenge");
        authenticatorData = vm.parseJsonBytes(fixture, ".authenticatorData");
        clientDataFields = vm.parseJsonString(fixture, ".clientDataFields");
        signature = vm.parseJsonBytes(fixture, ".signature");

        signer = new WebAuthnSigner(verifier, preparedPublicKey);
    }

    function _encode(bytes memory authData, string memory fields, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encode(authData, fields, sig);
    }

    function _isValid(bytes32 message, bytes memory encoded) internal view returns (bool) {
        return signer.isValidSignature(message, encoded) == ERC1271.MAGIC_VALUE;
    }

    function test_Configuration() public view {
        (IMLDSAVerifier v, address publicKey) = signer.getConfiguration();
        assertEq(address(v), address(verifier));
        assertEq(publicKey.code, preparedPublicKey);
    }

    function test_ValidSignature() public view {
        bytes memory encoded = _encode(authenticatorData, clientDataFields, signature);
        uint256 gas = gasleft();
        bytes4 magicValue = signer.isValidSignature(challenge, encoded);
        gas -= gasleft();
        assertEq(magicValue, ERC1271.MAGIC_VALUE);
        console2.log("isValidSignature gas", gas);
    }

    function test_LegacyIsValidSignatureRejectsOtherData() public view {
        bytes memory encoded = _encode(authenticatorData, clientDataFields, signature);
        assertEq(signer.isValidSignature(abi.encode(challenge), encoded), bytes4(0));
    }

    function test_WrongChallenge() public view {
        assertFalse(_isValid(~challenge, _encode(authenticatorData, clientDataFields, signature)));
    }

    function test_TamperedSignature() public {
        signature[100] ^= 0x01;
        assertFalse(_isValid(challenge, _encode(authenticatorData, clientDataFields, signature)));
    }

    function test_TamperedAuthenticatorData() public {
        authenticatorData[36] ^= 0x01;
        assertFalse(_isValid(challenge, _encode(authenticatorData, clientDataFields, signature)));
    }

    function test_TamperedClientDataFields() public view {
        string memory fields = '"origin":"https://evil.example","crossOrigin":false';
        assertFalse(_isValid(challenge, _encode(authenticatorData, fields, signature)));
    }

    function test_TruncatedSignature() public view {
        bytes memory sig = new bytes(2419);
        for (uint256 i = 0; i < sig.length; i++) {
            sig[i] = signature[i];
        }
        assertFalse(_isValid(challenge, _encode(authenticatorData, clientDataFields, sig)));
    }

    function test_RejectsPaddedEncoding() public view {
        bytes memory encoded = abi.encodePacked(_encode(authenticatorData, clientDataFields, signature), bytes32(0));
        assertFalse(_isValid(challenge, encoded));
    }

    function test_RejectsMissingUserVerification() public {
        // Clearing the UV flag also invalidates the signature, but the flag check comes first.
        authenticatorData[32] &= ~bytes1(0x04);
        assertFalse(_isValid(challenge, _encode(authenticatorData, clientDataFields, signature)));
    }

    function test_RejectsMalformedPreparedPublicKey() public {
        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        new WebAuthnSigner(verifier, new bytes(1312));

        bytes memory key = preparedPublicKey;
        key[0] = 0xef;
        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        new WebAuthnSigner(verifier, key);
    }

    function test_OtherSignerRejects() public {
        // A signer for a different key (here: the same blob with one t1hat coefficient changed)
        // must not accept the signature.
        bytes memory key = preparedPublicKey;
        key[100] ^= 0x01;
        WebAuthnSigner other = new WebAuthnSigner(verifier, key);
        bytes memory encoded = _encode(authenticatorData, clientDataFields, signature);
        assertEq(other.isValidSignature(challenge, encoded), bytes4(0));
    }

    function test_DeploymentGas() public {
        bytes memory key = preparedPublicKey;
        uint256 gas = gasleft();
        new WebAuthnSigner(verifier, key);
        gas -= gasleft();
        console2.log("WebAuthnSigner deployment gas (excl. calldata)", gas);
    }
}
