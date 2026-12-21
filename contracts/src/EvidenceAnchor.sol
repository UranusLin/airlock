// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title EvidenceAnchor
/// @notice Records that a document (Airlock's routing report) with a given
/// SHA-256 existed by a block time. The first anchoring of a hash keeps its
/// time; every call emits the event, so each submitter is on record.
contract EvidenceAnchor {
    /// @notice Block time at which `hash` was first anchored (0: never).
    mapping(bytes32 => uint256) public anchoredAt;

    event Anchored(bytes32 indexed hash, address indexed by, uint256 firstAnchoredAt);

    function anchor(bytes32 hash) external {
        uint256 first = anchoredAt[hash];
        if (first == 0) {
            first = block.timestamp;
            anchoredAt[hash] = first;
        }
        emit Anchored(hash, msg.sender, first);
    }
}
