// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {console} from "forge-std/Script.sol";
import {PublishLogic} from "./lib/PublishLogic.sol";
import {ERC8262Oracle} from "../src/ERC8262Oracle.sol";

/// @title PublishCredentialRoot -- publish one provider credential root
/// @notice Two steps, because the signing key never touches this process:
///   1. Run without CREDENTIAL_SIGNATURE: prints the EIP-712 digest and the
///      `/sign-credential-root` request body for the provider's signer daemon
///      (the xochi-sdk provider package DigestSigner, HSM-backed). Nothing is broadcast.
///   2. Run with CREDENTIAL_SIGNATURE (the daemon's `signature`): checks it recovers to
///      the provider's registered credential signer, then broadcasts as the publisher.
///
/// Usage (step 2; the sender must be the provider's publisher):
///   forge script script/PublishCredentialRoot.s.sol --rpc-url base_sepolia \
///     --account provider1-publisher --sender $PROVIDER_1_PUBLISHER --broadcast
///
/// Required env:
///   PROVIDER_ID, CREDENTIAL_ROOT (bytes32), CREDENTIAL_CID,
///   CREDENTIAL_NOT_BEFORE, CREDENTIAL_NOT_AFTER (unix seconds; must bracket the
///   publish block)
///
/// Optional env:
///   CREDENTIAL_SIGNATURE      -- 65-byte r || s || v hex from the signer daemon
///   ORACLE_ADDRESS            -- overrides contracts.ERC8262Oracle from deployments/<chainId>.json
///   CREDENTIAL_SIGNER_DEV_KEY -- DEV ONLY raw signing key, used when CREDENTIAL_SIGNATURE
///                                is unset; refused on chains 1 and 8453
contract PublishCredentialRoot is PublishLogic {
    function run() public {
        ERC8262Oracle oracle = ERC8262Oracle(_oracleAddress());
        Publication memory pub = Publication({
            providerId: vm.envUint("PROVIDER_ID"),
            root: vm.envBytes32("CREDENTIAL_ROOT"),
            cid: vm.envString("CREDENTIAL_CID"),
            notBefore: uint64(vm.envUint("CREDENTIAL_NOT_BEFORE")),
            notAfter: uint64(vm.envUint("CREDENTIAL_NOT_AFTER"))
        });
        _logSigningRequest(address(oracle), pub);

        bytes memory signature = vm.envOr("CREDENTIAL_SIGNATURE", bytes(""));
        if (signature.length == 0) {
            uint256 devKey = vm.envOr("CREDENTIAL_SIGNER_DEV_KEY", uint256(0));
            if (devKey == 0) {
                console.log("No CREDENTIAL_SIGNATURE: sign the digest above, then re-run with it set.");
                return;
            }
            signature = _devSign(devKey, _credentialRootDigest(address(oracle), pub));
        }
        _publishCredentialRoot(oracle, pub, signature);
    }

    function _oracleAddress() internal view returns (address) {
        address fromEnv = vm.envOr("ORACLE_ADDRESS", address(0));
        if (fromEnv != address(0)) return fromEnv;
        string memory path = string.concat("deployments/", vm.toString(block.chainid), ".json");
        require(vm.isFile(path), "no deployments/<chainId>.json; set ORACLE_ADDRESS");
        return vm.parseJsonAddress(vm.readFile(path), ".contracts.ERC8262Oracle");
    }
}
