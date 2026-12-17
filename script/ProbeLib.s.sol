// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.28;

import {RecordLogic} from "./lib/RecordLogic.sol";
import {OracleValidation} from "../src/libraries/OracleValidation.sol";
import {console} from "forge-std/Script.sol";

contract ProbeLib is RecordLogic {
    function run() public {
        console.log("lib", address(OracleValidation));
        _requireLibraryCode(address(OracleValidation), "OracleValidation", true);
        console.log("live check passed");
    }
}
