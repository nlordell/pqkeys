// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {deployMLDSA44Verifier} from "../script/Deploy.s.sol";
import {IMLDSAVerifier} from "../src/mldsa/IMLDSAVerifier.sol";
import {ERC1271} from "../src/libraries/ERC1271.sol";
import {WebAuthn} from "../src/libraries/WebAuthn.sol";
import {WebAuthnSigner} from "../src/WebAuthnSigner.sol";
import {WebAuthnSignerFactory} from "../src/WebAuthnSignerFactory.sol";

contract WebAuthnSignerFactoryTest is Test {
    WebAuthn.AuthenticatorFlags constant UP = WebAuthn.AuthenticatorFlags.wrap(0x01);
    WebAuthn.AuthenticatorFlags constant UP_UV = WebAuthn.AuthenticatorFlags.wrap(0x05);
    bytes32 constant CREDENTIAL_ID_HASH = keccak256("credential ID");

    event Created(address indexed signer, bytes32 indexed credentialIdHash);

    IMLDSAVerifier verifier;
    WebAuthnSignerFactory factory;

    bytes preparedPublicKey;
    string rpId;
    string origin;
    bytes32 challenge;
    bytes signature;

    function setUp() public {
        verifier = deployMLDSA44Verifier(vm.parseBytes(vm.readFile("helpers/f1600_170.hex")));
        factory = new WebAuthnSignerFactory(verifier);

        string memory fixture = vm.readFile("test/fixtures/webauthn.json");
        preparedPublicKey = vm.parseJsonBytes(fixture, ".preparedPublicKey");
        rpId = vm.parseJsonString(fixture, ".rpId");
        origin = vm.parseJsonString(fixture, ".origin");
        challenge = vm.parseJsonBytes32(fixture, ".challenge");
        signature = abi.encode(
            vm.parseJsonBytes(fixture, ".authenticatorData"),
            vm.parseJsonString(fixture, ".clientDataFields"),
            vm.parseJsonBytes(fixture, ".signature")
        );
    }

    function _getSigner(bytes32 credentialIdHash, string memory o, WebAuthn.AuthenticatorFlags flags) internal view returns (address) {
        return factory.getSigner(preparedPublicKey, credentialIdHash, rpId, o, flags);
    }

    function _createSigner() internal returns (address) {
        return factory.createSigner(preparedPublicKey, CREDENTIAL_ID_HASH, rpId, origin, UP_UV);
    }

    function test_CreatesSignerAtPredictedAddress() public {
        address expected = _getSigner(CREDENTIAL_ID_HASH, origin, UP_UV);
        assertEq(expected.code.length, 0);

        vm.expectEmit(true, true, true, true, address(factory));
        emit Created(expected, CREDENTIAL_ID_HASH);
        address signer = _createSigner();

        assertEq(signer, expected);
        (IMLDSAVerifier v, address publicKey,,,) = WebAuthnSigner(signer).getConfiguration();
        assertEq(address(v), address(verifier));
        assertEq(publicKey.code, preparedPublicKey);
    }

    function test_CreatedSignerVerifiesSignature() public {
        address signer = _createSigner();
        assertEq(WebAuthnSigner(signer).isValidSignature(challenge, signature), ERC1271.MAGIC_VALUE);
    }

    function test_CreateSignerIsIdempotent() public {
        address signer = _createSigner();

        vm.recordLogs();
        assertEq(_createSigner(), signer);
        assertEq(vm.getRecordedLogs().length, 0, "no event for an existing signer");
    }

    function test_AddressDependsOnCredentialIdAndConfiguration() public view {
        address signer = _getSigner(CREDENTIAL_ID_HASH, origin, UP_UV);
        assertNotEq(_getSigner(keccak256("other credential ID"), origin, UP_UV), signer);
        assertNotEq(_getSigner(CREDENTIAL_ID_HASH, "*", UP_UV), signer);
        assertNotEq(_getSigner(CREDENTIAL_ID_HASH, origin, UP), signer);
        assertNotEq(factory.getSigner(preparedPublicKey, CREDENTIAL_ID_HASH, "evil.example", origin, UP_UV), signer);

        bytes memory otherKey = preparedPublicKey;
        otherKey[100] ^= 0x01;
        assertNotEq(this.getSignerForKey(otherKey), signer);
    }

    function getSignerForKey(bytes calldata key) external view returns (address) {
        return factory.getSigner(key, CREDENTIAL_ID_HASH, rpId, origin, UP_UV);
    }

    function test_RevertsOnInvalidPublicKey() public {
        vm.expectRevert(WebAuthnSigner.InvalidPublicKey.selector);
        factory.createSigner(new bytes(1312), CREDENTIAL_ID_HASH, rpId, origin, UP_UV);
    }

    function test_CreateSignerGas() public {
        bytes memory key = preparedPublicKey;
        string memory rp = rpId;
        string memory o = origin;
        uint256 gas = gasleft();
        factory.createSigner(key, CREDENTIAL_ID_HASH, rp, o, UP_UV);
        gas -= gasleft();
        console2.log("createSigner gas (excl. calldata)", gas);
    }
}
