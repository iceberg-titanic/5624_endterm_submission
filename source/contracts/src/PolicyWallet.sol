// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// The tunables are the `constant`s inside the contract (they are part of the deployed bytecode):
//   MAX_DELAY, SLOW_FACTOR (owner timelock); MAX_ACTIVE_MANDATES, MAX_PAYMENTS, MAX_PERIOD, MIN_PERIOD,
//   COOLING_OFF (subscriptions); MIN_HEALTH_FLOOR (lowest health-factor floor the owner may set, 1.0).
//   Tokens, token limits, the swap router, swap pairs, the lending pool and its health-factor floor are set by the owner.

/// The private vault (see the private-vault project): fixed-size notes, deposit(commitment, ciphertext).
interface IPrivateVault {
    function denomination() external view returns (uint256);
    function deposit(uint256 commitment, bytes calldata ciphertext) external payable;
}

/// ERC-20, called through low-level calls (some tokens return no bool), so only used for its selectors.
interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function balanceOf(address who) external view returns (uint256);
}

/// Wrapped ETH: the wallet wraps ETH before a swap and unwraps ETH it receives from one (and on wrap / unwrap).
interface IWETH {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

/// Uniswap v3 SwapRouter02 (IV3SwapRouter): exactInputSingle has no deadline field; the wallet checks it.
interface ISwapRouter02 {
    struct ExactInputSingleParams {
        address tokenIn;
        address tokenOut;
        uint24 fee;
        address recipient;
        uint256 amountIn;
        uint256 amountOutMinimum;
        uint160 sqrtPriceLimitX96;
    }
    function exactInputSingle(ExactInputSingleParams calldata params) external payable returns (uint256 amountOut);
}

/// Aave V3 Pool: only the calls the wallet makes. Variable rate (mode 2), no referral code.
interface IAavePool {
    function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
    function withdraw(address asset, uint256 amount, address to) external returns (uint256);
    function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf) external;
    function repay(address asset, uint256 amount, uint256 interestRateMode, address onBehalfOf) external returns (uint256);
    function getUserAccountData(address user) external view returns (uint256, uint256, uint256, uint256, uint256, uint256);
}

/// @title PolicyWallet
/// @notice A smart-contract wallet whose spending rules are enforced on-chain.
///         The OWNER (the user's main key, ideally cold) sets the rules and can do anything.
///         The SESSION KEY (held by the signer / agent) can only send ETH within the rules:
///         allowlisted recipients, per-transaction limit, daily limit, expiry, revocable.
///         Even if the session key is stolen, the damage is capped by these rules.
///         Tokens: the session key may send an owner-allowlisted token to an allowlisted recipient, and swap
///         on the owner-chosen router through owner-chosen pairs, always within limits. Swap output always
///         comes back to this wallet. Lending: the session key may supply to and borrow from the owner-chosen
///         Aave pool for this wallet only, within the same limits, and never below the owner's health-factor floor.
contract PolicyWallet {
    // ---------------------------------------------------------------- types
    // A subscription the OWNER approved once. ANYONE may trigger a due payment: the contract
    // enforces who, how much, how often and how many times, so the trigger is untrusted.
    struct Mandate {
        address to;          // recipient (must be allowlisted)
        uint128 amount;      // exact wei per payment
        uint64 period;       // seconds between payments
        uint32 total;        // how many payments in all
        uint32 paid;         // how many so far
        uint64 nextDue;      // earliest time of the next payment
        bool cancelled;
    }

    /// Per-token session limits, in the token's own units. perTx == 0 means the token is not allowed.
    struct TokenLimit {
        uint128 perTx;
        uint128 daily;
        uint64 day;          // day index of `spent`
        uint128 spent;       // spent by the session key on `day`
    }

    /// A token allowed at deploy time, with its session limits (token units).
    struct TokenInit {
        address token;
        uint128 perTx;
        uint128 daily;
    }

    /// A swap pair allowed at deploy time through exactly one pool fee (same rules as setSwapPair).
    struct PairInit {
        address tokenA;
        address tokenB;
        uint24 fee;
    }

    /// Swap and lending venues at deploy time (one struct: a twelfth constructor argument is too deep for the stack).
    /// router 0 = swaps off (then `pairs` may still be listed, they wait for a router).
    /// lendingPool 0 = lending off; lendingWeth is the WETH that pool lists (ETH is wrapped into it to supply).
    struct VenueInit {
        address router;
        address weth;
        PairInit[] pairs;
        address lendingPool;
        address lendingWeth;
        uint96 minHealthFactor;   // 1e18 = 1.0; at least MIN_HEALTH_FLOOR when a pool is set
    }

    struct Session {
        address key;       // address allowed to spend within limits (0 = none)
        uint64 expiry;      // unix time after which the key is useless
        uint128 perTxLimit; // max wei per transaction
        uint128 dailyLimit; // max wei per UTC day
    }

    // ---------------------------------------------------------------- state
    address public owner;
    Session public session;
    mapping(address => bool) public isAllowedRecipient;

    uint64 public spendDay;     // day index (block.timestamp / 1 days) of `spentToday`
    uint128 public spentToday;  // wei spent by the session key on `spendDay`

    bool private locked;        // reentrancy guard

    // ---- private payments (optional) ----
    // The session key may deposit into ONE owner-chosen vault, under its OWN daily limit.
    // The vault hides the real recipient, so the recipient allowlist can't apply here:
    // this separate, small limit is what caps the risk instead.
    // ---- owner timelock ----
    // Every owner action that ADDS power (move funds, add contacts, raise limits, install a session
    // key, change the guardian, unfreeze, transfer ownership...) must be queued and waits `delay`.
    // The GUARDIAN can cancel a queued action. Actions that only REMOVE power stay instant.
    // delay = 0 (the default) means no timelock: used during first setup, then switched on.
    //
    // The slow path: an action queued with slow = true waits SLOW_FACTOR x delay and CANNOT be
    // cancelled. It breaks deadlocks: if the guardian key is stolen, the owner can still replace
    // the guardian; if the owner key is stolen, the real owner's normal-speed rescue finishes long
    // before an attacker's slow-path action, and the guardian cancels the attacker's fast ones.
    struct QueuedCall { bytes32 dataHash; uint64 eta; bool slow; bool executed; bool cancelled; }
    QueuedCall[] public queued;
    uint64 public delay;
    uint64 public constant MAX_DELAY = 30 days;
    uint64 public constant SLOW_FACTOR = 7;

    // ---- emergency freeze ----
    // pause(): owner, session key or guardian (making things safer is easy).
    // unpause(): OWNER ONLY (making things riskier is hard).
    // While paused the session key cannot spend; the owner still can (to rescue funds).
    bool public paused;
    address public guardian;           // a key that can ONLY freeze (e.g. on your phone)

    // ---- recurring payments ----
    Mandate[] public mandates;
    uint32 public activeMandates;
    uint32 public constant MAX_ACTIVE_MANDATES = 3;
    uint32 public constant MAX_PAYMENTS = 12;
    uint64 public constant MAX_PERIOD = 90 days;
    uint64 public constant MIN_PERIOD = 1 hours;
    uint64 public constant COOLING_OFF = 1 days;

    address public privateVault;       // 0 = private payments disabled
    uint128 public vaultDailyLimit;    // max wei the session key may deposit per UTC day
    uint64 public vaultSpendDay;
    uint128 public vaultSpentToday;

    // ---- tokens and swaps ----
    mapping(address => TokenLimit) public tokenLimits;
    address public swapRouter;         // Uniswap v3 SwapRouter02; 0 = swaps disabled
    address public weth;               // the WETH the router uses; ETH in/out of a swap is wrapped here
    mapping(bytes32 => uint24) private pairFee;   // sorted (tokenA, tokenB) -> the ONE pool fee allowed; 0 = not allowed

    // ---- lending (Aave V3) ----
    // Supply and borrow count against the session limits of the asset (ETH limits for ETH, token limits for a
    // token, so a token must be allowed first). Withdraw and repay only move this wallet's own position. After a
    // session-key borrow or withdraw the position's health factor must stay at or above minHealthFactor.
    address public lendingPool;        // Aave V3 Pool; 0 = lending disabled
    uint96 public minHealthFactor;     // 1e18 = 1.0
    address public lendingWeth;        // the WETH reserve of that pool; ETH is wrapped into it to supply
    uint96 public constant MIN_HEALTH_FLOOR = 1e18;

    // ---------------------------------------------------------------- events (on-chain audit trail)
    event Deposited(address indexed from, uint256 value);
    event Executed(address indexed by, address indexed to, uint256 value, bool viaSession);
    event SessionSet(address indexed key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit);
    event LimitsChanged(uint128 perTxLimit, uint128 dailyLimit, bool loweredBySession);
    event SessionRevoked(address indexed key, address indexed by);
    event RecipientSet(address indexed recipient, bool allowed);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event PrivateVaultSet(address indexed vault, uint128 dailyLimit);
    event MandateCreated(uint256 indexed id, address indexed to, uint256 amount, uint64 period, uint32 total, uint64 firstDue);
    event MandatePaid(uint256 indexed id, address indexed to, uint256 amount, uint32 paymentNumber, address triggeredBy);
    event MandateCancelled(uint256 indexed id, address indexed by);
    event CallQueued(uint256 indexed id, bytes data, uint64 eta, bool slow);
    event QueuedCancelled(uint256 indexed id, address indexed by);
    event QueuedExecuted(uint256 indexed id);
    event DelaySet(uint64 delay);
    event Paused(address indexed by);
    event Unpaused(address indexed by);
    event GuardianSet(address indexed guardian);
    event VaultDeposited(address indexed by, uint256 indexed commitment, uint256 value, bool viaSession);
    event TokenSent(address indexed by, address indexed token, address indexed to, uint256 amount, bool viaSession);
    event Swapped(address indexed by, address indexed tokenIn, address indexed tokenOut, uint256 amountIn, uint256 amountOut, bool viaSession);
    event Wrapped(address indexed by, uint256 amount, bool viaSession);
    event Unwrapped(address indexed by, uint256 amount, bool viaSession);
    event TokenLimitsSet(address indexed token, uint128 perTx, uint128 daily, address by);
    event SwapRouterSet(address indexed router, address indexed weth);
    event SwapPairSet(address indexed tokenA, address indexed tokenB, uint24 fee);
    /// action: 0 supply, 1 withdraw, 2 borrow, 3 repay. asset 0 = ETH. amount = what actually moved.
    event Lent(address indexed by, uint8 indexed action, address indexed asset, uint256 amount, bool viaSession);
    event LendingPoolSet(address indexed pool, address indexed weth);
    event MinHealthFactorSet(uint96 minHealthFactor);

    // ---------------------------------------------------------------- errors
    error NotOwner();
    error NotAuthorized();
    error SessionExpired();
    error RecipientNotAllowed(address to);
    error ZeroValue();
    error PerTxLimitExceeded(uint256 value, uint256 limit);
    error DailyLimitExceeded(uint256 wouldSpend, uint256 limit);
    error TransferFailed();
    error Reentrancy();
    error ZeroAddress();
    error VaultNotSet();
    error WalletPaused();
    error NoSuchMandate();
    error MandateIsCancelled();
    error MandateComplete();
    error NotDueYet(uint64 dueAt);
    error TooManyMandates();
    error BadMandate();
    error NotLower();
    error MustQueue();
    error NotReady(uint64 eta);
    error NoSuchQueued();
    error AlreadyDone();
    error DataMismatch();
    error DelayTooLong();
    error CannotCancel();
    error NoSession();
    error VaultDailyLimitExceeded(uint256 wouldSpend, uint256 limit);
    error BadSetup();
    error TokenNotAllowed(address token);
    error TokenPerTxLimitExceeded(address token, uint256 amount, uint256 limit);
    error TokenDailyLimitExceeded(address token, uint256 wouldSpend, uint256 limit);
    error TokenCallFailed(address token);
    error SwapsDisabled();
    error PairNotAllowed(address tokenA, address tokenB);
    error DeadlinePassed(uint256 deadline);
    error InsufficientOutput(uint256 received, uint256 minOut);
    error BadSwap();
    error WrapDisabled();
    error LendingDisabled();
    error HealthFactorTooLow(uint256 healthFactor, uint256 floor);

    // ---------------------------------------------------------------- modifiers
    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    /// Power-adding owner actions: allowed directly only while there is no timelock (delay == 0);
    /// otherwise only when executed from the queue (the wallet calling itself after the delay).
    function _ownerTimelocked() internal view {
        if (msg.sender == address(this)) return;
        if (msg.sender != owner) revert NotOwner();
        if (delay != 0) revert MustQueue();
    }

    /// Power-removing owner actions: always instant.
    function _ownerOrSelf() internal view {
        if (msg.sender != owner && msg.sender != address(this)) revert NotOwner();
    }

    modifier nonReentrant() {
        if (locked) revert Reentrancy();
        locked = true;
        _;
        locked = false;
    }

    /// @notice Deploy and set up in ONE transaction (the owner signs once):
    ///         owner, session key with its limits, allowlisted recipients, guardian, funds and gas for both keys.
    /// @param _sessionKey   0 = no session yet (no limits are read, `_sessionGas` must be 0)
    /// @param _recipients   allowlisted at once (same checks and RecipientSet events as setRecipient)
    /// @param _sessionGas   wei of msg.value forwarded to the session key so it can pay gas
    /// @param _guardian     0 = no guardian yet (`_guardianGas` must be 0)
    /// @param _guardianGas  wei of msg.value forwarded to the guardian so it can pay for a freeze; the rest stays here
    /// @param _tokens       tokens (e.g. USDC) the session key may use, with limits; same checks as setTokenLimits
    /// @param _swaps        swap router + WETH and the allowed pairs; same checks as setSwapRouter / setSwapPair;
    ///                      lending pool + its WETH and the health-factor floor; same checks as setMinHealthFactor /
    ///                      setLendingPool
    constructor(
        address _owner,
        address _sessionKey,
        uint64 _expiry,
        uint128 _perTxLimit,
        uint128 _dailyLimit,
        address[] memory _recipients,
        uint256 _sessionGas,
        address _guardian,
        uint256 _guardianGas,
        TokenInit[] memory _tokens,
        VenueInit memory _swaps
    ) payable {
        if (_owner == address(0)) revert ZeroAddress();
        owner = _owner;
        emit OwnershipTransferred(address(0), _owner);
        for (uint256 i; i < _recipients.length; ++i) _setRecipient(_recipients[i], true);
        if (_sessionKey != address(0)) _setSession(_sessionKey, _expiry, _perTxLimit, _dailyLimit);
        else if (_sessionGas != 0) revert BadSetup();
        if (_guardian != address(0)) {
            guardian = _guardian;
            emit GuardianSet(_guardian);
        } else if (_guardianGas != 0) revert BadSetup();
        for (uint256 i; i < _tokens.length; ++i) _initToken(_tokens[i]);
        _initSwaps(_swaps);
        if (_sessionGas > msg.value || _guardianGas > msg.value - _sessionGas) revert BadSetup();
        uint256 kept = msg.value - _sessionGas - _guardianGas;
        if (kept != 0) emit Deposited(msg.sender, kept);
        // Last, after all state is written. The new contract has no code yet, so nothing can call back into it.
        if (_sessionGas != 0) _forward(_sessionKey, _sessionGas);
        if (_guardianGas != 0) _forward(_guardian, _guardianGas);
    }

    function _initToken(TokenInit memory t) private {
        if (t.token == address(0)) revert ZeroAddress();
        if (t.perTx == 0 || t.daily == 0 || t.perTx > t.daily) revert BadSetup();
        tokenLimits[t.token].perTx = t.perTx;
        tokenLimits[t.token].daily = t.daily;
        emit TokenLimitsSet(t.token, t.perTx, t.daily, msg.sender);
    }

    function _initSwaps(VenueInit memory s) private {
        if (s.lendingPool != address(0)) {
            _setMinHealthFactor(s.minHealthFactor);
            _setLendingPool(s.lendingPool, s.lendingWeth);
        }
        if (s.router != address(0)) {
            if (s.weth == address(0)) revert ZeroAddress();
            swapRouter = s.router;
            weth = s.weth;
            emit SwapRouterSet(s.router, s.weth);
        }
        for (uint256 i; i < s.pairs.length; ++i) {
            PairInit memory p = s.pairs[i];
            if (p.tokenA == address(0) || p.tokenB == address(0)) revert ZeroAddress();
            if (p.tokenA == p.tokenB || p.fee == 0) revert BadSwap();
            pairFee[_pairKey(p.tokenA, p.tokenB)] = p.fee;
            emit SwapPairSet(p.tokenA, p.tokenB, p.fee);
        }
    }

    function _forward(address to, uint256 value) private {
        (bool ok, ) = to.call{value: value}("");
        if (!ok) revert TransferFailed();
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    // ---------------------------------------------------------------- spending

    /// @notice Send ETH. The owner is unrestricted; the session key is bound by the rules.
    ///         Plain ETH transfers only: no arbitrary calldata, so the session key cannot
    ///         call token contracts, approve spenders or change settings.
    function execute(address to, uint256 value) external nonReentrant {
        if (to == address(0)) revert ZeroAddress();
        if (value == 0) revert ZeroValue();

        bool viaSession;
        if (msg.sender == owner || msg.sender == address(this)) {
            // The owner can move any amount, but only through the timelock once it is on.
            _ownerTimelocked();
            viaSession = false;
        } else if (msg.sender == session.key && session.key != address(0)) {
            if (paused) revert WalletPaused();
            viaSession = true;
            _checkAndRecordSessionSpend(to, value);
        } else {
            revert NotAuthorized();
        }

        // State is updated before the external call (checks-effects-interactions).
        (bool ok,) = to.call{value: value}("");
        if (!ok) revert TransferFailed();
        emit Executed(msg.sender, to, value, viaSession);
    }

    function _checkAndRecordSessionSpend(address to, uint256 value) internal {
        Session memory s = session;
        if (block.timestamp >= s.expiry) revert SessionExpired();
        _checkRecipientAndRecordSpend(to, value);
    }

    /// Recipient allowlist, per-transaction limit and daily limit, WITHOUT the session expiry.
    /// Subscriptions use this: the owner authorised them, with a fixed recipient and amount,
    /// so they keep running even after the session key expires. Everything else still applies.
    function _checkRecipientAndRecordSpend(address to, uint256 value) internal {
        if (!isAllowedRecipient[to]) revert RecipientNotAllowed(to);
        _recordEthSpend(value);
    }

    /// The session's ETH per-transaction and daily limits. Sends, subscriptions and ETH swapped away share them.
    function _recordEthSpend(uint256 value) internal {
        Session memory s = session;
        if (value > s.perTxLimit) revert PerTxLimitExceeded(value, s.perTxLimit);

        uint64 today = uint64(block.timestamp / 1 days);
        uint256 spent = today == spendDay ? spentToday : 0;
        uint256 wouldSpend = spent + value;
        if (wouldSpend > s.dailyLimit) revert DailyLimitExceeded(wouldSpend, s.dailyLimit);

        spendDay = today;
        spentToday = uint128(wouldSpend); // safe: wouldSpend <= dailyLimit (uint128)
    }

    // ---------------------------------------------------------------- tokens and swaps

    /// Who may move value: the owner (timelocked once the timelock is on, no limits) or the session key
    /// (not paused, not expired; the caller then applies the limits). Returns true for the session key.
    function _spender() internal view returns (bool viaSession) {
        if (msg.sender == owner || msg.sender == address(this)) {
            _ownerTimelocked();
            return false;
        }
        if (msg.sender != session.key || session.key == address(0)) revert NotAuthorized();
        if (paused) revert WalletPaused();
        if (block.timestamp >= session.expiry) revert SessionExpired();
        return true;
    }

    function _recordTokenSpend(address token, uint256 amount) internal {
        TokenLimit storage t = tokenLimits[token];
        if (t.perTx == 0) revert TokenNotAllowed(token);
        if (amount > t.perTx) revert TokenPerTxLimitExceeded(token, amount, t.perTx);
        uint64 today = uint64(block.timestamp / 1 days);
        uint256 wouldSpend = (today == t.day ? t.spent : 0) + amount;
        if (wouldSpend > t.daily) revert TokenDailyLimitExceeded(token, wouldSpend, t.daily);
        t.day = today;
        t.spent = uint128(wouldSpend); // safe: wouldSpend <= daily (uint128)
    }

    /// @notice Send an ERC-20. Owner: any token, any recipient (timelocked; also the way to rescue a token
    ///         nobody allowlisted). Session key: allowlisted token, allowlisted recipient, per-token limits.
    function transferToken(address token, address to, uint256 amount) external nonReentrant {
        if (token == address(0) || to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroValue();
        bool viaSession = _spender();
        if (viaSession) {
            if (!isAllowedRecipient[to]) revert RecipientNotAllowed(to);
            _recordTokenSpend(token, amount);
        }
        _tokenCall(token, abi.encodeCall(IERC20.transfer, (to, amount)));
        emit TokenSent(msg.sender, token, to, amount, viaSession);
    }

    /// @notice Swap on the owner-chosen router, through an owner-allowed pair, output back to THIS wallet.
    ///         address(0) as tokenIn / tokenOut means ETH (wrapped / unwrapped here, around the swap).
    ///         amountIn counts against the input's session limits (ETH limits for ETH, token limits for a token).
    ///         The wallet builds the router call itself, so the caller cannot choose the recipient, the
    ///         router or the pool; minOut (> 0) is checked against the balance that actually arrived.
    function swap(address tokenIn, address tokenOut, uint256 amountIn, uint256 minOut, uint256 deadline)
        external nonReentrant returns (uint256 amountOut)
    {
        address router = swapRouter;
        address w = weth;
        if (router == address(0)) revert SwapsDisabled();
        if (amountIn == 0) revert ZeroValue();
        if (minOut == 0) revert BadSwap();
        if (block.timestamp > deadline) revert DeadlinePassed(deadline);
        address inT = tokenIn == address(0) ? w : tokenIn;
        address outT = tokenOut == address(0) ? w : tokenOut;
        if (inT == outT) revert BadSwap();
        uint24 fee = pairFee[_pairKey(inT, outT)];
        if (fee == 0) revert PairNotAllowed(inT, outT);

        bool viaSession = _spender();
        if (viaSession) {
            if (tokenIn == address(0)) _recordEthSpend(amountIn);
            else _recordTokenSpend(tokenIn, amountIn);
        }

        if (tokenIn == address(0)) IWETH(w).deposit{value: amountIn}();
        uint256 before = _balanceOf(outT);
        _tokenCall(inT, abi.encodeCall(IERC20.approve, (router, amountIn)));
        ISwapRouter02(router).exactInputSingle(ISwapRouter02.ExactInputSingleParams({
            tokenIn: inT, tokenOut: outT, fee: fee, recipient: address(this),
            amountIn: amountIn, amountOutMinimum: minOut, sqrtPriceLimitX96: 0
        }));
        _tokenCall(inT, abi.encodeCall(IERC20.approve, (router, 0))); // never leave an allowance behind
        amountOut = _balanceOf(outT) - before;   // what actually arrived, not what the router reports
        if (amountOut < minOut) revert InsufficientOutput(amountOut, minOut);
        if (tokenOut == address(0)) IWETH(w).withdraw(amountOut);
        emit Swapped(msg.sender, tokenIn, tokenOut, amountIn, amountOut, viaSession);
    }

    /// @notice Wrap `amount` of this wallet's ETH into the swap WETH, kept by THIS wallet. The value never leaves
    ///         the wallet, so no session limit applies; spending the WETH later counts against WETH's token limits
    ///         (a WETH without limits can only be unwrapped back by the session key).
    function wrap(uint256 amount) external nonReentrant {
        address w = weth;
        if (w == address(0)) revert WrapDisabled();
        if (amount == 0) revert ZeroValue();
        bool viaSession = _spender();
        IWETH(w).deposit{value: amount}();
        emit Wrapped(msg.sender, amount, viaSession);
    }

    /// @notice Unwrap `amount` of this wallet's swap WETH back into ETH, kept by THIS wallet. No session limit
    ///         applies (spending the ETH later counts against the ETH limits).
    function unwrap(uint256 amount) external nonReentrant {
        address w = weth;
        if (w == address(0)) revert WrapDisabled();
        if (amount == 0) revert ZeroValue();
        bool viaSession = _spender();
        IWETH(w).withdraw(amount);
        emit Unwrapped(msg.sender, amount, viaSession);
    }

    // ---------------------------------------------------------------- lending (Aave V3)

    /// @notice Supply to the lending pool for THIS wallet. asset 0 = ETH (wrapped into the pool's WETH first).
    ///         Counts against the asset's session limits, like a send.
    function supply(address asset, uint256 amount) external nonReentrant returns (uint256) {
        return _lend(0, asset, amount);
    }

    /// @notice Withdraw this wallet's supply back to THIS wallet. asset 0 = ETH (unwrapped after).
    ///         type(uint256).max = everything supplied. Session key: the health-factor floor applies after.
    function withdraw(address asset, uint256 amount) external nonReentrant returns (uint256) {
        return _lend(1, asset, amount);
    }

    /// @notice Borrow a token at the variable rate, owed by and paid to THIS wallet. Counts against the token's
    ///         session limits. Session key: the health-factor floor applies after.
    function borrow(address asset, uint256 amount) external nonReentrant returns (uint256) {
        return _lend(2, asset, amount);
    }

    /// @notice Repay this wallet's variable-rate debt in a token. type(uint256).max = all of it (the wallet must
    ///         hold enough). Only reduces risk, so no session limit applies.
    function repay(address asset, uint256 amount) external nonReentrant returns (uint256) {
        return _lend(3, asset, amount);
    }

    /// The wallet builds every pool call itself: onBehalfOf and the receiver are always this wallet, the pool is
    /// the owner's, an approval is exactly the amount and goes back to 0 after the call.
    function _lend(uint8 action, address asset, uint256 amount) private returns (uint256 done) {
        address pool = lendingPool;
        if (pool == address(0)) revert LendingDisabled();
        if (amount == 0) revert ZeroValue();
        if (asset == address(0) && action > 1) revert ZeroAddress();   // ETH is collateral only here
        address t = asset == address(0) ? lendingWeth : asset;

        bool viaSession = _spender();
        if (viaSession && action != 1 && action != 3) {   // supply, borrow
            if (asset == address(0)) _recordEthSpend(amount);
            else _recordTokenSpend(asset, amount);
        }

        if (action == 0) {
            if (asset == address(0)) IWETH(t).deposit{value: amount}();
            _tokenCall(t, abi.encodeCall(IERC20.approve, (pool, amount)));
            IAavePool(pool).supply(t, amount, address(this), 0);
            _tokenCall(t, abi.encodeCall(IERC20.approve, (pool, 0)));
            done = amount;
        } else if (action == 1) {
            done = IAavePool(pool).withdraw(t, amount, address(this));
            if (asset == address(0)) IWETH(t).withdraw(done);
        } else if (action == 2) {
            IAavePool(pool).borrow(t, amount, 2, 0, address(this));
            done = amount;
        } else {
            _tokenCall(t, abi.encodeCall(IERC20.approve, (pool, amount == type(uint256).max ? _balanceOf(t) : amount)));
            done = IAavePool(pool).repay(t, amount, 2, address(this));
            _tokenCall(t, abi.encodeCall(IERC20.approve, (pool, 0)));
        }

        if (viaSession && (action == 1 || action == 2)) {
            (,,,,, uint256 hf) = IAavePool(pool).getUserAccountData(address(this));
            if (hf < minHealthFactor) revert HealthFactorTooLow(hf, minHealthFactor);
        }
        emit Lent(msg.sender, action, asset, done, viaSession);
    }

    /// A token call that accepts both standard tokens (return true) and old ones that return nothing.
    function _tokenCall(address token, bytes memory data) private {
        if (token.code.length == 0) revert TokenCallFailed(token);
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && (ret.length < 32 || abi.decode(ret, (uint256)) != 1))) revert TokenCallFailed(token);
    }

    function _balanceOf(address token) private view returns (uint256) {
        (bool ok, bytes memory ret) = token.staticcall(abi.encodeCall(IERC20.balanceOf, (address(this))));
        if (!ok || ret.length < 32) revert TokenCallFailed(token);
        return abi.decode(ret, (uint256));
    }

    function _pairKey(address a, address b) private pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @notice The pool fee allowed for swaps between two tokens (order does not matter); 0 = not allowed.
    function swapFee(address tokenA, address tokenB) external view returns (uint24) {
        return pairFee[_pairKey(tokenA, tokenB)];
    }

    /// @notice How much of `token` the session key can still spend today (0 if not allowed, paused or expired).
    function tokenRemainingToday(address token) external view returns (uint256) {
        TokenLimit memory t = tokenLimits[token];
        if (paused || session.key == address(0) || block.timestamp >= session.expiry || t.perTx == 0) return 0;
        uint256 spent = uint64(block.timestamp / 1 days) == t.day ? t.spent : 0;
        return spent >= t.daily ? 0 : t.daily - spent;
    }

    // ---------------------------------------------------------------- views

    /// @notice How much the session key can still send today (0 if expired or none).
    function remainingToday() external view returns (uint256) {
        Session memory s = session;
        if (paused || s.key == address(0) || block.timestamp >= s.expiry) return 0;
        uint256 spent = uint64(block.timestamp / 1 days) == spendDay ? spentToday : 0;
        return spent >= s.dailyLimit ? 0 : s.dailyLimit - spent;
    }

    // ---------------------------------------------------------------- private payments

    /// @notice Deposit one note into the private vault. The vault's fixed amount is sent.
    ///         Owner: unrestricted. Session key: only before expiry and within vaultDailyLimit.
    ///         The commitment and ciphertext are opaque here: who the note is for is hidden
    ///         even from this contract. The signer checks the recipient off-chain.
    function depositToVault(uint256 commitment, bytes calldata ciphertext) external nonReentrant {
        address vault = privateVault;
        if (vault == address(0)) revert VaultNotSet();
        uint256 value = IPrivateVault(vault).denomination();

        bool viaSession;
        if (msg.sender == owner || msg.sender == address(this)) {
            _ownerTimelocked();
            viaSession = false;
        } else if (msg.sender == session.key && session.key != address(0)) {
            if (paused) revert WalletPaused();
            viaSession = true;
            if (block.timestamp >= session.expiry) revert SessionExpired();
            uint64 today = uint64(block.timestamp / 1 days);
            uint256 spent = today == vaultSpendDay ? vaultSpentToday : 0;
            uint256 wouldSpend = spent + value;
            if (wouldSpend > vaultDailyLimit) revert VaultDailyLimitExceeded(wouldSpend, vaultDailyLimit);
            vaultSpendDay = today;
            vaultSpentToday = uint128(wouldSpend);
        } else {
            revert NotAuthorized();
        }

        IPrivateVault(vault).deposit{value: value}(commitment, ciphertext);
        emit VaultDeposited(msg.sender, commitment, value, viaSession);
    }

    /// @notice How much the session key can still deposit into the vault today.
    function vaultRemainingToday() external view returns (uint256) {
        if (paused || privateVault == address(0) || session.key == address(0) || block.timestamp >= session.expiry) return 0;
        uint256 spent = uint64(block.timestamp / 1 days) == vaultSpendDay ? vaultSpentToday : 0;
        return spent >= vaultDailyLimit ? 0 : vaultDailyLimit - spent;
    }

    // ---------------------------------------------------------------- spending limits

    /// @notice Tighten the limits. The SESSION KEY may call this, because lowering only ever
    ///         REDUCES what can be spent. Both values must be <= the current ones, so it can
    ///         never be used to raise one limit while lowering the other.
    ///         A stolen session key can therefore only make the wallet safer.
    function lowerLimit(uint128 newPerTx, uint128 newDaily) external {
        if (session.key == address(0)) revert NoSession();
        bool allowed = msg.sender == owner || msg.sender == address(this)
            || msg.sender == session.key
            || (msg.sender == guardian && guardian != address(0));
        if (!allowed) revert NotAuthorized();
        if (newPerTx > session.perTxLimit || newDaily > session.dailyLimit) revert NotLower();
        if (newPerTx == session.perTxLimit && newDaily == session.dailyLimit) revert NotLower();
        if (newPerTx == 0 || newDaily == 0) revert BadMandate(); // use revokeSession to stop everything
        session.perTxLimit = newPerTx;
        session.dailyLimit = newDaily;
        emit LimitsChanged(newPerTx, newDaily, msg.sender != owner);
    }

    /// @notice Set the limits to ANY value. OWNER ONLY (timelocked): raising them increases risk.
    ///         Raising cannot be reached by the AI, the session key or the guardian.
    function setLimits(uint128 newPerTx, uint128 newDaily) external {
        _ownerTimelocked();
        if (session.key == address(0)) revert NoSession();
        if (newPerTx == 0 || newDaily == 0) revert BadMandate();
        session.perTxLimit = newPerTx;
        session.dailyLimit = newDaily;
        emit LimitsChanged(newPerTx, newDaily, false);
    }

    // ---------------------------------------------------------------- recurring payments

    /// @notice Create a subscription. OWNER ONLY: it grants ongoing authority.
    ///         The recipient must already be allowlisted, and the first payment cannot be
    ///         sooner than COOLING_OFF, so a mistaken approval can be cancelled before any money moves.
    function createMandate(address to, uint128 amount, uint64 period, uint32 total, uint64 firstDue)
        external returns (uint256 id)
    {
        _ownerTimelocked();
        if (to == address(0)) revert ZeroAddress();
        if (!isAllowedRecipient[to]) revert RecipientNotAllowed(to);
        if (amount == 0 || amount > session.perTxLimit) revert BadMandate();
        if (period < MIN_PERIOD || period > MAX_PERIOD) revert BadMandate();
        if (total == 0 || total > MAX_PAYMENTS) revert BadMandate();
        if (firstDue < block.timestamp + COOLING_OFF) revert BadMandate();
        if (activeMandates >= MAX_ACTIVE_MANDATES) revert TooManyMandates();

        id = mandates.length;
        mandates.push(Mandate(to, amount, period, total, 0, firstDue, false));
        activeMandates++;
        emit MandateCreated(id, to, amount, period, total, firstDue);
    }

    /// @notice Pay one due instalment. ANYONE may call it; all rules are checked here.
    ///         Missed payments do NOT pile up: one instalment per call, and the next due time is
    ///         set from now, so an outage is never followed by a burst of payments.
    function triggerMandate(uint256 id) external nonReentrant {
        if (paused) revert WalletPaused();
        if (id >= mandates.length) revert NoSuchMandate();
        Mandate storage m = mandates[id];
        if (m.cancelled) revert MandateIsCancelled();
        if (m.paid >= m.total) revert MandateComplete();
        if (block.timestamp < m.nextDue) revert NotDueYet(m.nextDue);
        if (!isAllowedRecipient[m.to]) revert RecipientNotAllowed(m.to);

        // Subscriptions share the normal daily and per-transaction limits: they cannot bypass
        // them. They do NOT require an unexpired session key, because the owner authorised
        // this exact recipient and amount when the subscription was created.
        _checkRecipientAndRecordSpend(m.to, m.amount);

        m.paid++;
        m.nextDue = uint64(block.timestamp) + m.period;
        if (m.paid >= m.total) { m.cancelled = true; activeMandates--; }
        uint256 value = m.amount;
        address to = m.to;
        uint32 n = m.paid;

        (bool ok,) = to.call{value: value}("");
        if (!ok) revert TransferFailed();
        emit MandatePaid(id, to, value, n, msg.sender);
    }

    /// @notice Cancel a subscription. Owner, session key or guardian: stopping is always easy.
    function cancelMandate(uint256 id) external {
        bool allowed = msg.sender == owner
            || (msg.sender == session.key && session.key != address(0))
            || (msg.sender == guardian && guardian != address(0));
        if (!allowed) revert NotAuthorized();
        if (id >= mandates.length) revert NoSuchMandate();
        Mandate storage m = mandates[id];
        if (m.cancelled) revert MandateIsCancelled();
        m.cancelled = true;
        activeMandates--;
        emit MandateCancelled(id, msg.sender);
    }

    function mandateCount() external view returns (uint256) { return mandates.length; }

    /// @notice True if this subscription can be paid right now.
    function mandateDue(uint256 id) external view returns (bool) {
        if (paused || id >= mandates.length) return false;
        Mandate memory m = mandates[id];
        return !m.cancelled && m.paid < m.total && block.timestamp >= m.nextDue
            && isAllowedRecipient[m.to] && address(this).balance >= m.amount;
    }

    // ---------------------------------------------------------------- owner timelock

    /// @notice Queue a power-adding owner action (ABI-encoded call to this wallet).
    ///         slow = false: waits `delay`, the guardian can cancel it.
    ///         slow = true:  waits SLOW_FACTOR x `delay`, nobody can cancel it (deadlock breaker).
    function queueCall(bytes calldata data, bool slow) external onlyOwner returns (uint256 id) {
        if (data.length < 4) revert DataMismatch();
        uint64 eta = uint64(block.timestamp) + (slow ? delay * SLOW_FACTOR : delay);
        id = queued.length;
        queued.push(QueuedCall(keccak256(data), eta, slow, false, false));
        emit CallQueued(id, data, eta, slow);
    }

    /// @notice Run a queued action once its delay has passed. Owner only.
    function executeQueued(uint256 id, bytes calldata data) external onlyOwner returns (bytes memory) {
        if (id >= queued.length) revert NoSuchQueued();
        QueuedCall storage q = queued[id];
        if (q.executed || q.cancelled) revert AlreadyDone();
        if (keccak256(data) != q.dataHash) revert DataMismatch();
        if (block.timestamp < q.eta) revert NotReady(q.eta);
        q.executed = true; // effects before the call
        (bool ok, bytes memory ret) = address(this).call(data);
        if (!ok) assembly { revert(add(ret, 32), mload(ret)) } // bubble up the real error
        emit QueuedExecuted(id);
        return ret;
    }

    /// @notice Cancel a queued action. The GUARDIAN can cancel normal-speed actions; slow-path
    ///         actions cannot be cancelled. The owner can cancel only when there is no guardian
    ///         (otherwise a stolen owner key could cancel the real owner's recovery).
    function cancelQueued(uint256 id) external {
        if (id >= queued.length) revert NoSuchQueued();
        QueuedCall storage q = queued[id];
        if (q.executed || q.cancelled) revert AlreadyDone();
        bool byGuardian = guardian != address(0) && msg.sender == guardian;
        bool byOwnerWithoutGuardian = guardian == address(0) && msg.sender == owner;
        if (!byGuardian && !byOwnerWithoutGuardian) revert NotAuthorized();
        if (q.slow) revert CannotCancel();
        q.cancelled = true;
        emit QueuedCancelled(id, msg.sender);
    }

    /// @notice Set the delay. Making it LONGER is safe and instant; making it shorter is timelocked.
    function setDelay(uint64 newDelay) external {
        if (newDelay > MAX_DELAY) revert DelayTooLong();
        if (newDelay >= delay) _ownerOrSelf();
        else _ownerTimelocked();
        delay = newDelay;
        emit DelaySet(newDelay);
    }

    function queuedCount() external view returns (uint256) { return queued.length; }

    // ---------------------------------------------------------------- emergency freeze

    /// @notice Freeze: the session key can no longer spend. Owner, session key or guardian.
    function pause() external {
        bool allowed = msg.sender == owner
            || (msg.sender == session.key && session.key != address(0))
            || (msg.sender == guardian && guardian != address(0));
        if (!allowed) revert NotAuthorized();
        paused = true;
        emit Paused(msg.sender);
    }

    /// @notice Unfreeze. OWNER ONLY: not the session key, not the guardian.
    function unpause() external {
        _ownerTimelocked(); // otherwise a stolen owner key could undo the guardian's freeze
        paused = false;
        emit Unpaused(msg.sender);
    }

    /// @notice Set (or clear with 0) the guardian: a key that can only freeze.
    function setGuardian(address g) external {
        _ownerTimelocked(); // otherwise a stolen owner key could remove the guardian, then act
        guardian = g;
        emit GuardianSet(g);
    }

    // ---------------------------------------------------------------- owner controls

    /// @notice Choose the vault for private payments and its daily limit. vault = 0 disables them.
    function setPrivateVault(address vault, uint128 dailyLimit) external {
        if (vault == address(0)) _ownerOrSelf(); // disabling is safe: instant
        else _ownerTimelocked();
        privateVault = vault;
        vaultDailyLimit = dailyLimit;
        emit PrivateVaultSet(vault, dailyLimit);
    }

    function setSession(address key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit) external {
        _ownerTimelocked(); // otherwise a stolen owner key could install its own session key
        _setSession(key, expiry, perTxLimit, dailyLimit);
    }

    function _setSession(address key, uint64 expiry, uint128 perTxLimit, uint128 dailyLimit) internal {
        if (key == address(0)) revert ZeroAddress();
        if (key == owner) revert NotAuthorized(); // the owner key must not double as a session key
        session = Session(key, expiry, perTxLimit, dailyLimit);
        emit SessionSet(key, expiry, perTxLimit, dailyLimit);
    }

    /// @notice Kill switch. The owner can revoke, and the session key can revoke itself.
    function revokeSession() external {
        if (msg.sender != owner && msg.sender != address(this) && msg.sender != session.key) revert NotAuthorized();
        address old = session.key;
        delete session;
        emit SessionRevoked(old, msg.sender);
    }

    function setRecipient(address recipient, bool allowed) external {
        if (allowed) _ownerTimelocked(); // adding a contact adds power
        else _ownerOrSelf();             // removing one is safe: instant
        _setRecipient(recipient, allowed);
    }

    function _setRecipient(address recipient, bool allowed) internal {
        if (recipient == address(0)) revert ZeroAddress();
        isAllowedRecipient[recipient] = allowed;
        emit RecipientSet(recipient, allowed);
    }

    /// @notice Allow a token for the session key with its limits (token units), or disallow it (both 0).
    ///         Adding or raising is timelocked. Lowering is instant and, like lowerLimit, the session key and
    ///         the guardian may do it too, since it only reduces what can be spent.
    function setTokenLimits(address token, uint128 perTx, uint128 daily) external {
        if (token == address(0)) revert ZeroAddress();
        if ((perTx == 0) != (daily == 0) || perTx > daily) revert BadSetup();
        TokenLimit storage t = tokenLimits[token];
        if (perTx <= t.perTx && daily <= t.daily) {
            bool allowed = msg.sender == owner || msg.sender == address(this)
                || (msg.sender == session.key && session.key != address(0))
                || (msg.sender == guardian && guardian != address(0));
            if (!allowed) revert NotAuthorized();
        } else {
            _ownerTimelocked();
        }
        t.perTx = perTx;
        t.daily = daily;
        emit TokenLimitsSet(token, perTx, daily, msg.sender);
    }

    /// @notice Set the swap router and its WETH. Timelocked (the router receives allowances); 0 disables, instantly.
    function setSwapRouter(address router, address weth_) external {
        if (router == address(0)) {
            _ownerOrSelf();
        } else {
            _ownerTimelocked();
            if (weth_ == address(0)) revert ZeroAddress();
        }
        swapRouter = router;
        weth = weth_;
        emit SwapRouterSet(router, weth_);
    }

    /// @notice Allow swaps between two tokens through exactly one pool fee tier (use the WETH address for ETH),
    ///         or forbid them (fee 0, instant). Pinning the pool stops a stolen session key from routing through
    ///         an attacker-made pool at another fee tier with a fake price.
    function setSwapPair(address tokenA, address tokenB, uint24 fee) external {
        if (tokenA == address(0) || tokenB == address(0)) revert ZeroAddress();
        if (tokenA == tokenB) revert BadSwap();
        if (fee == 0) _ownerOrSelf();
        else _ownerTimelocked();
        pairFee[_pairKey(tokenA, tokenB)] = fee;
        emit SwapPairSet(tokenA, tokenB, fee);
    }

    /// @notice Set the Aave pool and the WETH it lists. Timelocked (the pool receives allowances and can create
    ///         debt for this wallet); pool 0 disables lending, instantly. An existing position stays in the pool:
    ///         the owner can still reach it by setting the pool again. The floor must be set first.
    function setLendingPool(address pool, address weth_) external {
        if (pool == address(0)) _ownerOrSelf();
        else _ownerTimelocked();
        _setLendingPool(pool, weth_);
    }

    function _setLendingPool(address pool, address weth_) private {
        if (pool != address(0)) {
            if (weth_ == address(0)) revert ZeroAddress();
            if (minHealthFactor == 0) revert BadSetup();   // never a pool without a floor
        }
        lendingPool = pool;
        lendingWeth = weth_;
        emit LendingPoolSet(pool, weth_);
    }

    /// @notice The health factor (1e18 = 1.0) a session-key borrow or withdraw must leave. Raising it is instant
    ///         (safer); lowering it is timelocked. Never below MIN_HEALTH_FLOOR.
    function setMinHealthFactor(uint96 floor) external {
        if (floor >= minHealthFactor) _ownerOrSelf();
        else _ownerTimelocked();
        _setMinHealthFactor(floor);
    }

    function _setMinHealthFactor(uint96 floor) private {
        if (floor < MIN_HEALTH_FLOOR) revert BadSetup();
        minHealthFactor = floor;
        emit MinHealthFactorSet(floor);
    }

    /// @notice Several owner calls to this wallet in ONE transaction (the owner signs once), e.g. ETH limits,
    ///         every token's limits and the swap settings together. Each call runs by delegatecall into this
    ///         contract's own code, so msg.sender stays the owner and every check applies exactly as if it were
    ///         sent alone: a power-adding call still reverts with MustQueue once the timelock is on. Not payable
    ///         (msg.value is 0 in every call). All or nothing: one failing call reverts the whole batch.
    function multicall(bytes[] calldata calls) external onlyOwner {
        for (uint256 i; i < calls.length; ++i) {
            (bool ok, bytes memory ret) = address(this).delegatecall(calls[i]);
            if (!ok) assembly { revert(add(ret, 32), mload(ret)) }
        }
    }

    function transferOwnership(address newOwner) external {
        _ownerTimelocked();
        if (newOwner == address(0)) revert ZeroAddress();
        if (newOwner == session.key) revert NotAuthorized();
        emit OwnershipTransferred(owner, newOwner);
        owner = newOwner;
    }
}
