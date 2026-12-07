// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {deployMLDSA44Verifier} from "../script/Deploy.s.sol";
import {IMLDSAVerifier} from "../src/mldsa/IMLDSAVerifier.sol";
import {ERC1271} from "../src/libraries/ERC1271.sol";
import {WebAuthn} from "../src/libraries/WebAuthn.sol";
import {WebAuthnSigner} from "../src/WebAuthnSigner.sol";

contract WebAuthnSignerTest is Test {
    WebAuthn.AuthenticatorFlags constant UP = WebAuthn.AuthenticatorFlags.wrap(0x01);
    WebAuthn.AuthenticatorFlags constant UP_UV = WebAuthn.AuthenticatorFlags.wrap(0x05);
    WebAuthn.AuthenticatorFlags constant UP_UV_BE = WebAuthn.AuthenticatorFlags.wrap(0x0d);
    bytes32 constant CREDENTIAL_ID_HASH = keccak256("credential ID");

    event Created(bytes32 indexed credentialIdHash);

    IMLDSAVerifier verifier;
    WebAuthnSigner signer;

    bytes preparedPublicKey;
    string rpId;
    string origin;
    bytes32 challenge;
    bytes authenticatorData;
    string clientDataFields;
    bytes signature;

    function setUp() public {
        verifier = deployMLDSA44Verifier(vm.parseBytes(vm.readFile("helpers/f1600_170.hex")));

        string memory fixture = vm.readFile("test/fixtures/webauthn.json");
        preparedPublicKey = vm.parseJsonBytes(fixture, ".preparedPublicKey");
        rpId = vm.parseJsonString(fixture, ".rpId");
        origin = vm.parseJsonString(fixture, ".origin");
        challenge = vm.parseJsonBytes32(fixture, ".challenge");
        authenticatorData = vm.parseJsonBytes(fixture, ".authenticatorData");
        clientDataFields = vm.parseJsonString(fixture, ".clientDataFields");
        signature = vm.parseJsonBytes(fixture, ".signature");

        signer = _deploy(preparedPublicKey, rpId, origin, UP_UV);
    }

    function _deploy(bytes memory key, string memory rp, string memory o, WebAuthn.AuthenticatorFlags flags)
        internal
        returns (WebAuthnSigner)
    {
        return new WebAuthnSigner(verifier, key, CREDENTIAL_ID_HASH, rp, o, flags);
    }

    function _encode(bytes memory authData, string memory fields, bytes memory sig) internal pure returns (bytes memory) {
        return abi.encode(authData, fields, sig);
    }

    function _isValid(bytes32 message, bytes memory encoded) internal view returns (bool) {
        return signer.isValidSignature(message, encoded) == ERC1271.MAGIC_VALUE;
    }

    function test_Configuration() public view {
        (IMLDSAVerifier v, address publicKey, bytes32 rpIdHash, bytes32 originHash, WebAuthn.AuthenticatorFlags flags) =
            signer.getConfiguration();
        assertEq(address(v), address(verifier));
        assertEq(publicKey.code, preparedPublicKey);
        assertEq(rpIdHash, sha256(bytes(rpId)));
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(rpIdHash, bytes32(authenticatorData), "fixture RP ID hash");
        bytes memory originField = abi.encodePacked('"origin":"', origin, '"');
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(bytes30(originHash), bytes30(keccak256(originField)));
        // forge-lint: disable-next-line(unsafe-typecast)
        assertEq(uint16(uint256(originHash)), originField.length);
        assertEq(WebAuthn.AuthenticatorFlags.unwrap(flags), WebAuthn.AuthenticatorFlags.unwrap(UP_UV));
    }

    function test_WrongRpId() public {
        WebAuthnSigner other = _deploy(preparedPublicKey, "evil.example", origin, UP_UV);
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), bytes4(0));
    }

    function test_WrongOrigin() public {
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, "https://app.safe.global", UP_UV);
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), bytes4(0));
    }

    function test_OriginMustMatchExactly() public {
        // The expected origin is a prefix of the signed origin, but the closing quote is part of the
        // compared field.
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, "https://safe.globa", UP_UV);
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), bytes4(0));
    }

    function test_ShortClientDataFields() public view {
        assertFalse(_isValid(challenge, _encode(authenticatorData, '"origin":"', signature)));
    }

    function test_AnyOrigin() public {
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, "*", UP_UV);
        (,,, bytes32 originHash,) = other.getConfiguration();
        assertEq(originHash, bytes32(0));
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), ERC1271.MAGIC_VALUE);
    }

    function test_RejectsTooLongOrigin() public {
        // `"origin":"` and the closing quote add 11 bytes, so this is one byte over the limit.
        string memory longOrigin = string(new bytes(type(uint16).max - 10));
        vm.expectRevert(WebAuthn.InvalidOrigin.selector);
        _deploy(preparedPublicKey, rpId, longOrigin, UP_UV);
    }

    function test_UserPresenceOnly() public {
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, origin, UP);
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), ERC1271.MAGIC_VALUE);
    }

    function test_RejectsMissingRequiredFlag() public {
        // The fixture's authenticator data has UP and UV set, but not BE (backup eligible).
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, origin, UP_UV_BE);
        assertEq(other.isValidSignature(challenge, _encode(authenticatorData, clientDataFields, signature)), bytes4(0));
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
        _deploy(new bytes(1312), rpId, origin, UP_UV);

        bytes memory key = preparedPublicKey;
        key[0] = 0xef;
        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        _deploy(key, rpId, origin, UP_UV);
    }

    function test_OtherSignerRejects() public {
        // A signer for a different key (here: the same blob with one t1hat coefficient changed)
        // must not accept the signature.
        bytes memory key = preparedPublicKey;
        key[100] ^= 0x01;
        WebAuthnSigner other = _deploy(key, rpId, origin, UP_UV);
        bytes memory encoded = _encode(authenticatorData, clientDataFields, signature);
        assertEq(other.isValidSignature(challenge, encoded), bytes4(0));
    }

    function test_EmitsCreated() public {
        address expected = vm.computeCreateAddress(address(this), vm.getNonce(address(this)));
        vm.expectEmit(true, true, true, true, expected);
        emit Created(CREDENTIAL_ID_HASH);
        WebAuthnSigner other = _deploy(preparedPublicKey, rpId, origin, UP_UV);
        assertEq(address(other), expected);
    }

    function test_DeploymentGas() public {
        bytes memory key = preparedPublicKey;
        string memory rp = rpId;
        string memory o = origin;
        uint256 gas = gasleft();
        new WebAuthnSigner(verifier, key, CREDENTIAL_ID_HASH, rp, o, UP_UV);
        gas -= gasleft();
        console2.log("WebAuthnSigner deployment gas (excl. calldata)", gas);
    }
}
