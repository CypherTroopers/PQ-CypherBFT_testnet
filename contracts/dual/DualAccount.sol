// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IAccount, PackedUserOperation} from "@account-abstraction/contracts/interfaces/IAccount.sol";

interface IEntryPointV08 {
    function getPackedUserOpTypeHash() external pure returns (bytes32);
}

/// Newchain ERC-4337 account for an existing ECDSA owner and a dedicated
/// ML-DSA-44 key. All spending goes through the trusted EntryPoint.
contract DualAccount is IAccount {
    address private constant VERIFIER = address(0x0c44);
    uint256 private constant SIGNATURE_SIZE = 65 + 1312 + 2420;
    address public immutable entryPoint;
    address public immutable owner;
    bytes32 public immutable pqKeyHash;

    error InvalidConfiguration();
    error OnlyEntryPoint();
    error InvalidOperation();
    error VerifierUnavailable();

    constructor(address ep, address signer, bytes memory publicKey) {
        if (block.chainid != 1616666 || ep.code.length == 0 || signer == address(0) ||
            publicKey.length != 1312 || keccak256(publicKey) == keccak256(new bytes(1312))) {
            revert InvalidConfiguration();
        }
        // Check the interface as well as deployment provenance in the client.
        if (IEntryPointV08(ep).getPackedUserOpTypeHash() != keccak256(
            "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)"
        )) revert InvalidConfiguration();
        (bool ok, bytes memory result) = VERIFIER.staticcall("");
        if (!ok || result.length != 32 || uint256(bytes32(result)) != 0) revert VerifierUnavailable();
        entryPoint = ep;
        owner = signer;
        pqKeyHash = keccak256(publicKey);
    }

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert OnlyEntryPoint();
        _;
    }

    receive() external payable {}

    // EntryPoint v0.8 computes the EIP-712 hash and consumes the nonce.
    // The untrusted operation supplies neither the owner nor the commitment.
    function validateUserOp(PackedUserOperation calldata op, bytes32 userOpHash, uint256 missingAccountFunds)
        external override onlyEntryPoint returns (uint256)
    {
        if (op.sender != address(this) || op.callData.length < 4 ||
            bytes4(op.callData[:4]) != this.execute.selector) revert InvalidOperation();
        uint256 validationData = 1;
        if (op.signature.length == SIGNATURE_SIZE) {
            (bool ok, bytes memory result) = VERIFIER.staticcall(
                abi.encodePacked(userOpHash, owner, pqKeyHash, op.signature)
            );
            if (!ok || result.length != 32) revert VerifierUnavailable();
            if (uint256(bytes32(result)) == 1) validationData = 0;
        }
        if (missingAccountFunds != 0) {
            // EntryPoint checks prefund before validationData. As in BaseAccount,
            // a signature failure rolls this deposit back with the entire call.
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (paid);
        }
        return validationData;
    }

    function execute(address to, uint256 value, bytes calldata data) external onlyEntryPoint {
        (bool ok, bytes memory result) = to.call{value: value}(data);
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(result, 32), mload(result))
            }
        }
    }
}
