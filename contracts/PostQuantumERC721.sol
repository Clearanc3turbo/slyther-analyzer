// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Minimal owner-minted ERC-721 with on-chain SPHINCS+ signatures.
contract PostQuantumERC721 {
    string public name;
    string public symbol;
    string private immutable metadataURI;

    address public owner;
    uint256 public totalSupply;
    mapping(uint256 => address) private _owners;
    mapping(address => uint256) private _balances;
    mapping(uint256 => address) private _tokenApprovals;
    mapping(address => mapping(address => bool)) private _operatorApprovals;
    mapping(uint256 => bytes) private _postQuantumSignatures;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed owner, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed owner, address indexed operator, bool approved);
    event PostQuantumMint(address indexed to, uint256 indexed tokenId, bytes32 signatureHash);

    constructor(string memory name_, string memory symbol_, string memory metadataURI_) {
        name = name_;
        symbol = symbol_;
        metadataURI = metadataURI_;
        owner = msg.sender;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function balanceOf(address account) external view returns (uint256) {
        require(account != address(0), "zero address");
        return _balances[account];
    }

    function ownerOf(uint256 tokenId) public view returns (address) {
        address tokenOwner = _owners[tokenId];
        require(tokenOwner != address(0), "nonexistent token");
        return tokenOwner;
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        require(_owners[tokenId] != address(0), "nonexistent token");
        return _tokenApprovals[tokenId];
    }

    function isApprovedForAll(address account, address operator) external view returns (bool) {
        return _operatorApprovals[account][operator];
    }

    function approve(address approved, uint256 tokenId) external {
        address tokenOwner = ownerOf(tokenId);
        require(msg.sender == tokenOwner || _operatorApprovals[tokenOwner][msg.sender], "not approved");
        _tokenApprovals[tokenId] = approved;
        emit Approval(tokenOwner, approved, tokenId);
    }

    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function transferFrom(address from, address to, uint256 tokenId) public {
        address tokenOwner = ownerOf(tokenId);
        require(tokenOwner == from, "incorrect from");
        require(to != address(0), "zero to");
        require(
            msg.sender == tokenOwner ||
            msg.sender == _tokenApprovals[tokenId] ||
            _operatorApprovals[tokenOwner][msg.sender],
            "not approved"
        );

        delete _tokenApprovals[tokenId];
        _balances[from] -= 1;
        _balances[to] += 1;
        _owners[tokenId] = to;
        emit Transfer(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        transferFrom(from, to, tokenId);
    }

    function tokenURI(uint256 tokenId) external view returns (string memory) {
        require(_owners[tokenId] != address(0), "nonexistent token");
        return metadataURI;
    }

    function postQuantumSignature(uint256 tokenId) external view returns (bytes memory) {
        require(_owners[tokenId] != address(0), "nonexistent token");
        return _postQuantumSignatures[tokenId];
    }

    function mint(address to, bytes calldata sphincsPlusSignature) external onlyOwner returns (uint256 tokenId) {
        require(to != address(0), "zero to");
        require(sphincsPlusSignature.length != 0, "missing signature");

        tokenId = totalSupply + 1;
        totalSupply = tokenId;
        _balances[to] += 1;
        _owners[tokenId] = to;
        _postQuantumSignatures[tokenId] = sphincsPlusSignature;

        emit Transfer(address(0), to, tokenId);
        emit PostQuantumMint(to, tokenId, keccak256(sphincsPlusSignature));
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == 0x80ac58cd || interfaceId == 0x5b5e139f;
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "zero owner");
        owner = newOwner;
    }
}
