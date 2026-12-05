// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @title IcebergNFT: a one-owner ERC-721 collection that the Iceberg session key mints into.
/// @notice
/// - Every token is minted to `owner` (the account that deployed the collection: the PolicyWallet owner's MetaMask
///   account). The minter (the session key) can create tokens but can never choose who receives them, so a stolen
///   session key can at most mint unwanted tokens to the owner. It cannot move, approve or burn anything.
/// - A token's metadata URI (a data: URI with the image inside) is stored on-chain as the runtime code of a separate
///   data contract (the SSTORE2 pattern): about 200 gas per byte instead of 20,000 per 32-byte storage slot. The data
///   contract's code starts with STOP (0x00), so calling it does nothing.
/// - The owner caps mints per UTC day (`maxMintsPerDay`, 0 = minting off). The cap bounds what a stolen session key
///   can mint and the gas it can burn doing so; the off-chain signer reads it but the contract enforces it.
/// - Standard ERC-721 transfers and approvals work for whoever holds a token; the collection adds no other powers.
contract IcebergNFT {
    // TUNABLE PARAMETERS
    uint256 public constant MAX_URI_BYTES = 24_000;   // one data contract: EIP-170 caps runtime code at 24,576 bytes

    string public name;
    string public symbol;
    address public immutable owner;   // receives every minted token; sets the minter
    address public minter;            // the session key; address(0) = minting off
    uint256 public totalSupply;       // token ids are 1..totalSupply
    uint32 public maxMintsPerDay;     // set by the owner; 0 = no mints
    uint64 public mintDay;            // day index (block.timestamp / 1 days) of `mintedToday`
    uint32 public mintedToday;

    mapping(uint256 => address) private _ownerOf;
    mapping(address => uint256) private _balanceOf;
    mapping(uint256 => address) private _approved;
    mapping(address => mapping(address => bool)) private _operator;
    mapping(uint256 => address) private _uriData;

    event Transfer(address indexed from, address indexed to, uint256 indexed tokenId);
    event Approval(address indexed holder, address indexed approved, uint256 indexed tokenId);
    event ApprovalForAll(address indexed holder, address indexed operator, bool approved);
    event MinterChanged(address indexed minter);
    event MaxMintsPerDayChanged(uint32 maxMintsPerDay);

    error NotOwner();
    error NotMinter();
    error BadUri();
    error NoToken();
    error NotAllowed();
    error BadRecipient();
    error WriteFailed();
    error DailyCapReached();

    constructor(address owner_, address minter_, string memory name_, string memory symbol_, uint32 maxMintsPerDay_) {
        if (owner_ == address(0)) revert BadRecipient();
        owner = owner_;
        minter = minter_;
        name = name_;
        symbol = symbol_;
        maxMintsPerDay = maxMintsPerDay_;
        emit MinterChanged(minter_);
        emit MaxMintsPerDayChanged(maxMintsPerDay_);
    }

    // ---------------------------------------------------------------- owner / minter

    /// The owner rotates the session key (or turns minting off with address(0)).
    function setMinter(address minter_) external {
        if (msg.sender != owner) revert NotOwner();
        minter = minter_;
        emit MinterChanged(minter_);
    }

    /// The owner sets how many tokens may be minted per UTC day (0 turns minting off).
    function setMaxMintsPerDay(uint32 maxMintsPerDay_) external {
        if (msg.sender != owner) revert NotOwner();
        maxMintsPerDay = maxMintsPerDay_;
        emit MaxMintsPerDayChanged(maxMintsPerDay_);
    }

    /// Mints still allowed today (UTC).
    function mintsLeftToday() public view returns (uint32) {
        uint32 used = uint64(block.timestamp / 1 days) == mintDay ? mintedToday : 0;
        return used >= maxMintsPerDay ? 0 : maxMintsPerDay - used;
    }

    /// Mint one token to `owner` with `uri` as its tokenURI. Only the minter, within today's cap.
    function mint(bytes calldata uri) external returns (uint256 tokenId) {
        if (msg.sender != minter || msg.sender == address(0)) revert NotMinter();
        if (uri.length == 0 || uri.length > MAX_URI_BYTES) revert BadUri();
        uint64 today = uint64(block.timestamp / 1 days);
        if (today != mintDay) {
            mintDay = today;
            mintedToday = 0;
        }
        if (mintedToday >= maxMintsPerDay) revert DailyCapReached();
        unchecked { mintedToday += 1; }
        tokenId = ++totalSupply;
        _uriData[tokenId] = _write(uri);
        _ownerOf[tokenId] = owner;
        unchecked { _balanceOf[owner] += 1; }
        emit Transfer(address(0), owner, tokenId);
    }

    // ---------------------------------------------------------------- ERC-721 views

    function supportsInterface(bytes4 id) external pure returns (bool) {
        return id == 0x01ffc9a7 || id == 0x80ac58cd || id == 0x5b5e139f;   // ERC-165, ERC-721, ERC-721 Metadata
    }

    function ownerOf(uint256 tokenId) public view returns (address holder) {
        holder = _ownerOf[tokenId];
        if (holder == address(0)) revert NoToken();
    }

    function balanceOf(address holder) external view returns (uint256) {
        if (holder == address(0)) revert BadRecipient();
        return _balanceOf[holder];
    }

    function tokenURI(uint256 tokenId) external view returns (string memory) {
        ownerOf(tokenId);
        address data = _uriData[tokenId];
        uint256 size = data.code.length - 1;   // skip the leading STOP byte
        bytes memory out = new bytes(size);
        assembly { extcodecopy(data, add(out, 32), 1, size) }
        return string(out);
    }

    function getApproved(uint256 tokenId) external view returns (address) {
        ownerOf(tokenId);
        return _approved[tokenId];
    }

    function isApprovedForAll(address holder, address operator) external view returns (bool) {
        return _operator[holder][operator];
    }

    // ---------------------------------------------------------------- ERC-721 transfers (for the holder)

    function approve(address spender, uint256 tokenId) external {
        address holder = ownerOf(tokenId);
        if (msg.sender != holder && !_operator[holder][msg.sender]) revert NotAllowed();
        _approved[tokenId] = spender;
        emit Approval(holder, spender, tokenId);
    }

    function setApprovalForAll(address operator, bool approved) external {
        _operator[msg.sender][operator] = approved;
        emit ApprovalForAll(msg.sender, operator, approved);
    }

    function transferFrom(address from, address to, uint256 tokenId) public {
        address holder = ownerOf(tokenId);
        if (holder != from) revert NotAllowed();
        if (to == address(0)) revert BadRecipient();
        if (msg.sender != holder && !_operator[holder][msg.sender] && msg.sender != _approved[tokenId]) {
            revert NotAllowed();
        }
        delete _approved[tokenId];
        unchecked {
            _balanceOf[from] -= 1;
            _balanceOf[to] += 1;
        }
        _ownerOf[tokenId] = to;
        emit Transfer(from, to, tokenId);
    }

    function safeTransferFrom(address from, address to, uint256 tokenId) external {
        safeTransferFrom(from, to, tokenId, "");
    }

    function safeTransferFrom(address from, address to, uint256 tokenId, bytes memory data) public {
        transferFrom(from, to, tokenId);
        if (to.code.length > 0) {
            (bool ok, bytes memory ret) = to.call(
                abi.encodeWithSelector(0x150b7a02, msg.sender, from, tokenId, data));   // onERC721Received
            if (!ok || ret.length != 32 || abi.decode(ret, (bytes4)) != 0x150b7a02) revert BadRecipient();
        }
    }

    // ---------------------------------------------------------------- SSTORE2 write

    /// Deploy a contract whose runtime code is 0x00 ++ data. Init code: PUSH4 len, DUP1, PUSH1 14, PUSH1 0,
    /// CODECOPY, PUSH1 0, RETURN (14 bytes), followed by the code it returns.
    function _write(bytes calldata data) private returns (address pointer) {
        bytes memory init = abi.encodePacked(hex"63", uint32(data.length + 1), hex"80600e6000396000f3", hex"00", data);
        assembly { pointer := create(0, add(init, 32), mload(init)) }
        if (pointer == address(0)) revert WriteFailed();
    }
}
