// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// Test only (packages/agent/test): the part of an ERC-8004 Identity
/// Registry that the BNB Agent SDK's registerAgent uses, for a local chain.
contract StubIdentityRegistry {
    struct MetadataEntry {
        string metadataKey;
        bytes metadataValue;
    }

    uint256 public nextId = 1;
    mapping(uint256 => address) public ownerOf;
    mapping(uint256 => string) public tokenURI;
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Registered(uint256 indexed agentId, string agentURI, address indexed owner);

    function register(string calldata agentURI, MetadataEntry[] calldata) external returns (uint256 agentId) {
        agentId = nextId++;
        ownerOf[agentId] = msg.sender;
        balanceOf[msg.sender] += 1;
        tokenURI[agentId] = agentURI;
        emit Transfer(address(0), msg.sender, agentId);
        emit Registered(agentId, agentURI, msg.sender);
    }

    function setAgentURI(uint256 agentId, string calldata newURI) external {
        require(ownerOf[agentId] == msg.sender, "not owner");
        tokenURI[agentId] = newURI;
    }

    function getAgentWallet(uint256 agentId) external view returns (address) {
        return ownerOf[agentId];
    }
}
