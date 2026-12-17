// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {DeploymentConfig} from "./DeploymentConfig.sol";
import {ERC8262Oracle} from "../../src/ERC8262Oracle.sol";
import {IERC8262OracleErrors} from "../../src/interfaces/IERC8262OracleErrors.sol";
import {EIP712CredentialRoot} from "../../src/libraries/EIP712CredentialRoot.sol";

/// @title PublishLogic -- publish a credential root through the provider signer interface
/// @notice The provider's credential signer (an HSM-backed `DigestSigner` from
///         the xochi-sdk provider package, served by the reference daemon's `/sign-credential-root`)
///         signs the EIP-712 `CredentialRootPublication`; the provider's publisher EOA
///         broadcasts it. This logic never holds the signer key: it takes the 65-byte
///         signature as input, checks that it recovers to the signer registered on the
///         Oracle, and only then broadcasts as the publisher.
abstract contract PublishLogic is DeploymentConfig {
    struct Publication {
        uint256 providerId;
        bytes32 root;
        string cid;
        uint64 notBefore;
        uint64 notAfter;
    }

    /// @dev Same digest as `ERC8262Oracle.publishCredentialRoot` and the xochi-sdk provider package's
    ///      `credentialRootDigest`; bound to `block.chainid` and the Oracle address.
    function _credentialRootDigest(address oracle, Publication memory pub) internal view returns (bytes32) {
        return EIP712CredentialRoot.toTypedDataHash(
            EIP712CredentialRoot.buildDomainSeparator(oracle),
            pub.providerId,
            pub.root,
            keccak256(bytes(pub.cid)),
            pub.notBefore,
            pub.notAfter
        );
    }

    /// @dev Print what the signer operator needs: the digest and the daemon request body.
    function _logSigningRequest(address oracle, Publication memory pub) internal view {
        console.log("CredentialRootPublication digest:", vm.toString(_credentialRootDigest(oracle, pub)));
        console.log("POST /sign-credential-root body:");
        console.log(
            string.concat(
                "{\"chainId\":",
                vm.toString(block.chainid),
                ",\"oracleAddress\":\"",
                vm.toString(oracle),
                "\",\"providerId\":\"",
                vm.toString(pub.providerId),
                "\",\"root\":\"",
                vm.toString(pub.root),
                "\",\"cid\":\"",
                pub.cid,
                "\",\"notBefore\":\"",
                vm.toString(uint256(pub.notBefore)),
                "\",\"notAfter\":\"",
                vm.toString(uint256(pub.notAfter)),
                "\"}"
            )
        );
    }

    /// @dev DEV ONLY: sign with a raw key held by this process. Allowed only on the test
    ///      chains in `_isDevSigningChain` (84532, 11155111, 31337); refused everywhere else.
    ///      Testnet roots that the xochi-sdk client or Xochi staging will rely on must come from
    ///      the HSM-backed signer instead; see docs/DEPLOYMENT.md "Dev-only fallback".
    function _devSign(uint256 key, bytes32 digest) internal view returns (bytes memory) {
        require(
            _isDevSigningChain(block.chainid), "dev credential signer refused: chain is not an allowlisted test chain"
        );
        console.log("WARNING: credential root signed with a raw dev key (not HSM custody)");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _recover(bytes32 digest, bytes memory signature) internal pure returns (address) {
        require(signature.length == 65, "signature must be 65 bytes (r || s || v)");
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 32))
            s := mload(add(signature, 64))
            v := byte(0, mload(add(signature, 96)))
        }
        if (v < 27) v += 27;
        return ecrecover(digest, v, r, s);
    }

    function _publishCredentialRoot(ERC8262Oracle oracle, Publication memory pub, bytes memory signature) internal {
        address signer = oracle.getCredentialSigner(pub.providerId);
        address publisher = oracle.getProviderPublisher(pub.providerId);
        require(signer != address(0), "provider has no credential signer registered");
        require(publisher != address(0), "provider has no publisher registered");
        require(publisher != signer, "publisher and credential signer must differ");

        _requireField(pub.root, "credential root");
        bytes32 digest = _credentialRootDigest(address(oracle), pub);
        require(_recover(digest, signature) == signer, "signature does not recover to the registered credential signer");

        console.log("Publishing credential root for provider", pub.providerId);
        console.log("  root:", vm.toString(pub.root));
        console.log("  publisher:", publisher);
        console.log("  credential signer:", signer);

        vm.startBroadcast(publisher);
        oracle.publishCredentialRoot(pub.providerId, pub.root, pub.cid, pub.notBefore, pub.notAfter, signature);
        vm.stopBroadcast();

        require(oracle.isValidCredentialRoot(pub.root), "post-publish: root not valid");
        IERC8262OracleErrors.CredentialRootInfo memory info = oracle.getCredentialRoot(pub.root);
        require(info.providerId == pub.providerId, "post-publish: provider mismatch");
        console.log("Credential root published and valid.");
    }
}
