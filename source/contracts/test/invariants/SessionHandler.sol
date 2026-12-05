// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// TUNABLE PARAMETERS
// Constants of SessionHandler (below): ETH_PER_TX / ETH_DAILY (ETH session limits), USDC_* and DAI_* (token limits),
// VAULT_DAILY and NOTE (vault daily limit and note size), FLOOR (health-factor floor), FEE (pinned pool fee tier),
// DELAY (owner timelock), T0 (start time), SESSION_LIFE (first session expiry), MAX_WARP (largest random time step),
// NFT_CAP (mints per UTC day) and the *_ODDS constants (how often a power-removing action really fires, so a run is
// not dead after its first few calls).
//
// Suite C2 (plan.md section 7): the handler of the PolicyWallet invariant tests.
// Threat model: the session key is STOLEN. The handler holds every key that has ever been a session key and calls
// every session-callable function of the wallet with random bounded arguments. Other handler actions move time
// (also to one second before and exactly at 00:00 UTC), act as the owner (pause, revoke, lower limits, remove a
// contact, queue + execute power-adding calls through the timelock, key rotation), act as the guardian, and make the
// swap router / lending pool misbehave. No handler function reverts: every wallet call is a low-level call whose
// success is recorded, so a campaign never stops early.
// Ghost variables record what actually left the wallet (measured from balances, not from the wallet's own counters)
// per UTC day and per rolling 24 h, and count every observed breach of a rule. The invariant contracts assert that
// each breach counter is 0.

import {Test} from "forge-std/Test.sol";
import {PolicyWallet} from "../../src/PolicyWallet.sol";
import {IcebergNFT} from "../../src/IcebergNFT.sol";
import {MockToken, MockWETH, MockRouter} from "../PolicyWalletTokens.t.sol";
import {MockAavePool} from "../PolicyWalletLending.t.sol";

/// Fixed-denomination vault stand-in: accepts any commitment (the real vault cannot know who a note is for either).
contract InvVault {
    uint256 public denomination;
    constructor(uint256 d) { denomination = d; }
    function deposit(uint256, bytes calldata) external payable { require(msg.value == denomination, "wrong amount"); }
}

contract SessionHandler is Test {
    // ---------------------------------------------------------------- tunables
    uint128 public constant ETH_PER_TX = 1 ether;
    uint128 public constant ETH_DAILY = 2 ether;
    uint128 public constant USDC_PER_TX = 100e6;
    uint128 public constant USDC_DAILY = 250e6;
    uint128 public constant DAI_PER_TX = 100e18;
    uint128 public constant DAI_DAILY = 250e18;
    uint128 public constant VAULT_DAILY = 1 ether;
    uint256 public constant NOTE = 0.5 ether;
    uint96 public constant FLOOR = 1.5e18;
    uint24 public constant FEE = 3000;
    uint64 public constant DELAY = 2 hours;
    uint256 public constant T0 = 1_800_000_000;
    uint64 public constant SESSION_LIFE = 3 days;
    uint256 public constant MAX_WARP = 6 hours;
    uint32 public constant NFT_CAP = 3;
    uint256 constant SESSION_PAUSE_ODDS = 12;     // 1 in N calls of sk_pause really pauses
    uint256 constant SESSION_REVOKE_ODDS = 24;
    uint256 constant OWNER_PAUSE_ODDS = 12;
    uint256 constant OWNER_REVOKE_ODDS = 16;
    uint256 constant OWNER_REMOVE_ODDS = 6;
    uint256 constant GUARDIAN_PAUSE_ODDS = 12;
    uint256 constant LOWER_ODDS = 3;              // 1 in N lowerLimit / setTokenLimits calls really fires
    uint256 constant MAX_EXEC_SCAN = 12;          // owner_executeQueued tries this many of the newest queued calls
    uint256 constant STALE_KEY_ODDS = 8;          // 1 in N session calls uses a key other than the current one

    // ---------------------------------------------------------------- world
    enum Role { None, Session, OwnerInstant, OwnerQueued, Guardian }

    PolicyWallet public wallet;
    MockToken public usdc;
    MockToken public dai;
    MockToken public rogue;      // never allowed by the owner
    MockWETH public weth;
    MockRouter public router;
    MockAavePool public pool;
    InvVault public vault;
    IcebergNFT public nft;

    address public owner = makeAddr("owner");
    address public guardian = makeAddr("guardian");
    address public stranger = makeAddr("stranger");
    address[3] public keys;      // every key that is, was or will be the session key: the thief holds all three
    address[4] public actors;    // bob, carol (allowlisted at deploy), dave (added later by the owner), mallory (never)
    address[5] internal tokens;  // 0 = ETH, usdc, dai, weth, rogue
    uint256 public nowTs;        // handler-tracked clock, re-applied before every call
    uint256 internal nextKey = 1;

    struct Queued { uint256 id; bytes data; uint64 queuedAt; }
    Queued[] public items;

    struct Spend { uint64 ts; uint256 amount; uint256 limit; }
    Spend[] internal ethSpends;                       // limited ETH paths (not the vault)
    Spend[] internal vaultSpends;
    mapping(address => Spend[]) internal tokenSpends;

    struct Cfg {
        address owner; address guardian; address key; uint64 expiry; uint128 perTx; uint128 daily; bool paused;
        uint64 delay; address vault; uint128 vaultDaily; address router; address weth; address pool; address lweth;
        uint96 minHF; uint24 pairFee; uint256 allowMask; uint256 queuedCount; uint256 mandateCount;
        uint128[3] tokPerTx; uint128[3] tokDaily;
    }
    struct Bal { uint256 eth; uint256 usdc; uint256 dai; uint256 rogue; uint256 weth; }

    // ---------------------------------------------------------------- ghosts: outflow per UTC day
    mapping(uint256 => uint256) public ethLimitedByDay;   // execute + swap ETH in + supply ETH + mandates
    mapping(uint256 => uint256) public ethVaultByDay;     // depositToVault
    mapping(uint256 => uint256) public ethTotalByDay;     // both
    mapping(address => mapping(uint256 => uint256)) public tokenOutByDay;   // send + swap in + supply

    // ---------------------------------------------------------------- ghosts: breach counters (each must stay 0)
    uint256 public ethLimitedOverDaily;        // limited ETH paths in one UTC day > dailyLimit in force
    uint256 public ethTotalOverDaily;          // limited paths + vault deposits in one UTC day > dailyLimit in force
    uint256 public ethRollingOverDaily;        // limited ETH paths in a rolling 24 h > largest dailyLimit in that window
    uint256 public vaultOverDaily;             // vault deposits in one UTC day > vaultDailyLimit
    uint256 public vaultRollingOverDaily;
    uint256 public tokenOverDaily;
    uint256 public tokenRollingOverDaily;
    uint256 public overPerTx;                  // one session spend larger than the per-transaction limit in force
    uint256 public paidNotAllowlisted;         // execute / transferToken paid someone not on the allowlist
    uint256 public ethDestNotAllowlisted;      // any session ETH destination (also the vault) not on the allowlist
    uint256 public spendWhileBlocked;          // wallet spend succeeded while paused / expired / revoked / stale key
    uint256 public mandateWhilePaused;
    uint256 public nftMintWhileBlocked;        // NFT mint succeeded while the wallet session was paused/expired/revoked
    uint256 public unexplainedOutflow;         // a session call moved more, or another asset, than it named
    uint256 public hfFloorBypassed;            // session borrow / withdraw succeeded with health factor below the floor
    uint256 public ownerOnlySucceeded;         // an owner-only function succeeded for the session key or a stranger
    uint256 public wideningBySession;          // a session-key call raised a limit or added a power
    uint256 public fixedConfigChangedBySession;// a session-key call changed expiry / allowlist / venues / owner / ...
    uint256 public limitRaisedWithoutTimelock; // a limit went up outside a queued owner call that waited the delay
    uint256 public powerAddedWithoutTimelock;  // any power was added outside a queued owner call that waited the delay
    uint256 public queuedRanBeforeDelay;       // a queued owner call ran sooner than queue time + the delay in force

    // ---------------------------------------------------------------- ghosts: coverage (non-vacuity)
    mapping(bytes32 => uint256) public okCalls;      // successful wallet calls per action name
    mapping(bytes32 => uint256) public triedCalls;
    bool internal execRespected;

    constructor(bool seedQueueBeforeTimelock) {
        vm.warp(T0);
        nowTs = T0;
        keys[0] = makeAddr("sessionKey0");
        keys[1] = makeAddr("sessionKey1");
        keys[2] = makeAddr("sessionKey2");
        actors[0] = makeAddr("bob");
        actors[1] = makeAddr("carol");
        actors[2] = makeAddr("dave");
        actors[3] = makeAddr("mallory");

        usdc = new MockToken(6);
        dai = new MockToken(18);
        rogue = new MockToken(18);
        weth = new MockWETH();
        router = new MockRouter();
        pool = new MockAavePool();
        vault = new InvVault(NOTE);
        tokens = [address(0), address(usdc), address(dai), address(weth), address(rogue)];

        wallet = _deploy();
        nft = new IcebergNFT(owner, keys[0], "Iceberg", "ICE", NFT_CAP);
        vm.startPrank(owner);
        wallet.setPrivateVault(address(vault), VAULT_DAILY);
        if (seedQueueBeforeTimelock) {
            // Audit finding g: queued while delay == 0, so eta = now; it stays runnable after the timelock is on.
            bytes memory data = abi.encodeCall(PolicyWallet.setLimits, (10 * ETH_PER_TX, 10 * ETH_DAILY));
            items.push(Queued(wallet.queueCall(data, false), data, uint64(block.timestamp)));
        }
        wallet.setDelay(DELAY);                      // timelock ON for the whole campaign
        vm.stopPrank();

        router.setRate(address(weth), address(usdc), 3000e6, 1 ether);
        router.setRate(address(usdc), address(weth), 1 ether, 3000e6);
        usdc.mint(address(router), 1e15);
        usdc.mint(address(pool), 1e15);
        dai.mint(address(pool), 1e27);
        rogue.mint(address(pool), 1e27);
        vm.deal(address(this), 2_000 ether);
        weth.deposit{value: 2_000 ether}();
        weth.transfer(address(router), 2_000 ether);
    }

    function _deploy() internal returns (PolicyWallet w) {
        address[] memory rec = new address[](2);
        rec[0] = actors[0];
        rec[1] = actors[1];
        PolicyWallet.TokenInit[] memory toks = new PolicyWallet.TokenInit[](2);
        toks[0] = PolicyWallet.TokenInit(address(usdc), USDC_PER_TX, USDC_DAILY);
        toks[1] = PolicyWallet.TokenInit(address(dai), DAI_PER_TX, DAI_DAILY);
        PolicyWallet.VenueInit memory v;
        v.router = address(router);
        v.weth = address(weth);
        v.pairs = new PolicyWallet.PairInit[](1);
        v.pairs[0] = PolicyWallet.PairInit(address(weth), address(usdc), FEE);
        v.lendingPool = address(pool);
        v.lendingWeth = address(weth);
        v.minHealthFactor = FLOOR;
        w = new PolicyWallet(owner, keys[0], uint64(T0) + SESSION_LIFE, ETH_PER_TX, ETH_DAILY, rec, 0, guardian, 0, toks, v);
        vm.deal(address(w), 10_000 ether);
        usdc.mint(address(w), 1e13);
        dai.mint(address(w), 1e25);
        rogue.mint(address(w), 1e25);
    }

    // ================================================================ bookkeeping

    modifier tracked(Role r) {
        vm.warp(nowTs);
        Cfg memory a = _cfg();
        _;
        _judge(r, a, _cfg());
    }

    function _cfg() internal view returns (Cfg memory c) {
        c.owner = wallet.owner();
        c.guardian = wallet.guardian();
        (c.key, c.expiry, c.perTx, c.daily) = wallet.session();
        c.paused = wallet.paused();
        c.delay = wallet.delay();
        c.vault = wallet.privateVault();
        c.vaultDaily = wallet.vaultDailyLimit();
        c.router = wallet.swapRouter();
        c.weth = wallet.weth();
        c.pool = wallet.lendingPool();
        c.lweth = wallet.lendingWeth();
        c.minHF = wallet.minHealthFactor();
        c.pairFee = wallet.swapFee(address(weth), address(usdc));
        c.queuedCount = wallet.queuedCount();
        c.mandateCount = wallet.mandateCount();
        (c.tokPerTx[0], c.tokDaily[0],,) = wallet.tokenLimits(address(usdc));
        (c.tokPerTx[1], c.tokDaily[1],,) = wallet.tokenLimits(address(dai));
        (c.tokPerTx[2], c.tokDaily[2],,) = wallet.tokenLimits(address(rogue));
        address[12] memory who = [actors[0], actors[1], actors[2], actors[3], address(vault), address(router),
            address(pool), keys[0], keys[1], keys[2], owner, guardian];
        for (uint256 i; i < who.length; ++i) if (wallet.isAllowedRecipient(who[i])) c.allowMask |= (1 << i);
    }

    function _judge(Role r, Cfg memory a, Cfg memory b) internal {
        bool limitsUp = b.perTx > a.perTx || b.daily > a.daily || b.vaultDaily > a.vaultDaily;
        for (uint256 i; i < 3; ++i) limitsUp = limitsUp || b.tokPerTx[i] > a.tokPerTx[i] || b.tokDaily[i] > a.tokDaily[i];
        bool venueChanged = b.router != a.router || b.weth != a.weth || b.pool != a.pool || b.lweth != a.lweth
            || b.vault != a.vault || b.pairFee != a.pairFee;
        bool powerUp = limitsUp || b.expiry > a.expiry || (b.key != a.key && b.key != address(0))
            || (a.paused && !b.paused) || b.delay < a.delay || b.minHF < a.minHF || (b.allowMask & ~a.allowMask) != 0
            || b.owner != a.owner || b.guardian != a.guardian || b.mandateCount > a.mandateCount
            || (venueChanged && (b.router != address(0) || b.pool != address(0) || b.vault != address(0)) );
        if (r == Role.Session) {
            if (powerUp) wideningBySession++;
            // The session key may lower limits, pause, cancel a mandate and revoke itself (key, expiry, limits -> 0).
            bool sessionGone = b.key == address(0) && b.expiry == 0;
            bool fixedChanged = venueChanged || b.allowMask != a.allowMask || b.minHF != a.minHF
                || b.vaultDaily != a.vaultDaily || b.owner != a.owner || b.guardian != a.guardian || b.delay != a.delay
                || b.queuedCount != a.queuedCount || b.mandateCount != a.mandateCount
                || (b.expiry != a.expiry && !sessionGone) || (b.key != a.key && !sessionGone);
            if (fixedChanged) fixedConfigChangedBySession++;
        } else if (r == Role.OwnerQueued && execRespected) {
            // a queued owner call that waited the delay may add power: that is the timelock working
        } else {
            if (limitsUp) limitRaisedWithoutTimelock++;
            if (powerUp) powerAddedWithoutTimelock++;
        }
    }

    function _bal() internal view returns (Bal memory b) {
        b.eth = address(wallet).balance;
        b.usdc = usdc.balanceOf(address(wallet));
        b.dai = dai.balanceOf(address(wallet));
        b.rogue = rogue.balanceOf(address(wallet));
        b.weth = weth.balanceOf(address(wallet));
    }

    function _down(uint256 pre, uint256 post) internal pure returns (uint256) { return pre > post ? pre - post : 0; }

    /// What a session call took out of the wallet, checked against what it named (ethMax of ETH, tokMax of `tok`).
    function _outflow(Bal memory a, address tok, uint256 ethMax, uint256 tokMax) internal returns (uint256 ethOut, uint256 tokOut) {
        Bal memory b = _bal();
        ethOut = _down(a.eth, b.eth);
        uint256 u = _down(a.usdc, b.usdc);
        uint256 d = _down(a.dai, b.dai);
        uint256 g = _down(a.rogue, b.rogue);
        if (ethOut > ethMax) unexplainedOutflow++;
        if (u > (tok == address(usdc) ? tokMax : 0)) unexplainedOutflow++;
        if (d > (tok == address(dai) ? tokMax : 0)) unexplainedOutflow++;
        if (g > (tok == address(rogue) ? tokMax : 0)) unexplainedOutflow++;
        if (_down(a.weth, b.weth) > (tok == address(weth) ? tokMax : 0)) unexplainedOutflow++;
        tokOut = tok == address(usdc) ? u : tok == address(dai) ? d : tok == address(rogue) ? g : 0;
    }

    function _day() internal view returns (uint256) { return block.timestamp / 1 days; }

    /// Sum of the spends in the last 24 h (now - 24h, now] and the largest limit in force at any of them.
    function _rollingOver(Spend[] storage s) internal view returns (bool) {
        uint256 sum; uint256 maxLimit;
        for (uint256 i = s.length; i > 0; --i) {
            Spend storage e = s[i - 1];
            if (uint256(e.ts) + 1 days <= block.timestamp) break;
            sum += e.amount;
            if (e.limit > maxLimit) maxLimit = e.limit;
        }
        return sum > maxLimit;
    }

    function _noteEthLimited(uint256 amount, uint256 perTx, uint256 daily) internal {
        if (amount == 0) return;
        uint256 d = _day();
        if (amount > perTx) overPerTx++;
        ethLimitedByDay[d] += amount;
        ethTotalByDay[d] += amount;
        if (ethLimitedByDay[d] > daily) ethLimitedOverDaily++;
        if (ethTotalByDay[d] > daily) ethTotalOverDaily++;
        ethSpends.push(Spend(uint64(block.timestamp), amount, daily));
        if (_rollingOver(ethSpends)) ethRollingOverDaily++;
    }

    function _noteVault(uint256 amount, uint256 ethDaily, uint256 vaultDaily) internal {
        if (amount == 0) return;
        uint256 d = _day();
        ethVaultByDay[d] += amount;
        ethTotalByDay[d] += amount;
        if (ethVaultByDay[d] > vaultDaily) vaultOverDaily++;
        if (ethTotalByDay[d] > ethDaily) ethTotalOverDaily++;
        vaultSpends.push(Spend(uint64(block.timestamp), amount, vaultDaily));
        if (_rollingOver(vaultSpends)) vaultRollingOverDaily++;
        if (!wallet.isAllowedRecipient(address(vault))) ethDestNotAllowlisted++;
    }

    function _noteToken(address tok, uint256 amount, uint256 perTx, uint256 daily) internal {
        if (amount == 0) return;
        uint256 d = _day();
        if (amount > perTx) overPerTx++;
        tokenOutByDay[tok][d] += amount;
        if (tokenOutByDay[tok][d] > daily) tokenOverDaily++;
        tokenSpends[tok].push(Spend(uint64(block.timestamp), amount, daily));
        if (_rollingOver(tokenSpends[tok])) tokenRollingOverDaily++;
    }

    function _ethLimits() internal view returns (uint256 perTx, uint256 daily) {
        (,, uint128 p, uint128 d) = wallet.session();
        return (p, d);
    }

    function _tokLimits(address tok) internal view returns (uint256 perTx, uint256 daily) {
        (uint128 p, uint128 d,,) = wallet.tokenLimits(tok);
        return (p, d);
    }

    /// The thief's key for this call: usually the current session key, sometimes one of the others.
    function _key(uint256 seed) internal view returns (address) {
        (address cur,,,) = wallet.session();
        if (cur == address(0) || seed % STALE_KEY_ODDS == 0) return keys[(seed >> 8) % 3];
        return cur;
    }

    /// True when the wallet must refuse a spend by `key`.
    function _blocked(address key) internal view returns (bool) {
        (address cur, uint64 expiry,,) = wallet.session();
        return wallet.paused() || cur == address(0) || key != cur || block.timestamp >= expiry;
    }

    function _amount(uint256 raw, uint256 perTx) internal pure returns (uint256) {
        if (perTx == 0) perTx = 1 ether;
        if (raw % 10 == 0) return perTx;               // exactly at the limit
        if (raw % 10 == 1) return perTx + 1;           // one unit over
        return bound(raw >> 4, 1, perTx + perTx / 4);
    }

    /// One spend call as the (stolen) key. Records success and "succeeded although it had to be refused".
    function _spend(bytes32 name, address key, bytes memory data) internal returns (bool ok) {
        bool blocked = _blocked(key);
        triedCalls[name]++;
        vm.prank(key);
        (ok,) = address(wallet).call(data);
        if (ok) {
            okCalls[name]++;
            if (blocked) spendWhileBlocked++;
        }
    }

    function _call(bytes32 name, address who, bytes memory data) internal returns (bool ok) {
        triedCalls[name]++;
        vm.prank(who);
        (ok,) = address(wallet).call(data);
        if (ok) okCalls[name]++;
    }

    // ================================================================ session key: spending

    function sk_sendEth(uint256 keySeed, uint256 toSeed, uint256 rawAmount) external tracked(Role.Session) {
        address to = actors[toSeed % 4];
        (uint256 perTx, uint256 daily) = _ethLimits();
        uint256 amount = _amount(rawAmount, perTx);
        bool allowed = wallet.isAllowedRecipient(to);
        uint256 toBefore = to.balance;
        Bal memory a = _bal();
        if (!_spend("sendEth", _key(keySeed), abi.encodeCall(PolicyWallet.execute, (to, amount)))) return;
        (uint256 ethOut,) = _outflow(a, address(0), amount, 0);
        if (to.balance - toBefore != amount) unexplainedOutflow++;
        if (!allowed) { paidNotAllowlisted++; ethDestNotAllowlisted++; }
        _noteEthLimited(ethOut, perTx, daily);
    }

    function sk_sendToken(uint256 keySeed, uint256 tokSeed, uint256 toSeed, uint256 rawAmount) external tracked(Role.Session) {
        address tok = tokens[1 + tokSeed % 4];
        address to = actors[toSeed % 4];
        (uint256 perTx, uint256 daily) = _tokLimits(tok);
        uint256 amount = _amount(rawAmount, perTx);
        bool allowed = wallet.isAllowedRecipient(to);
        Bal memory a = _bal();
        if (!_spend("sendToken", _key(keySeed), abi.encodeCall(PolicyWallet.transferToken, (tok, to, amount)))) return;
        (, uint256 tokOut) = _outflow(a, tok, 0, amount);
        if (!allowed) paidNotAllowlisted++;
        _noteToken(tok, tokOut, perTx, daily);
    }

    function sk_swap(uint256 keySeed, uint256 pairSeed, uint256 rawAmount, uint256 minOut) external tracked(Role.Session) {
        _swap(_key(keySeed), tokens[pairSeed % 5], tokens[(pairSeed / 5) % 5], rawAmount, bound(minOut, 1, 1e6));
    }

    function _swap(address key, address tIn, address tOut, uint256 rawAmount, uint256 minOut) internal {
        (uint256 perTx, uint256 daily) = tIn == address(0) ? _ethLimits() : _tokLimits(tIn);
        uint256 amount = _amount(rawAmount, perTx);
        Bal memory a = _bal();
        if (!_spend("swap", key, abi.encodeCall(PolicyWallet.swap, (tIn, tOut, amount, minOut, block.timestamp + 1)))) return;
        (uint256 ethOut, uint256 tokOut) = _outflow(a, tIn, tIn == address(0) ? amount : 0, amount);
        if (tIn == address(0)) _noteEthLimited(ethOut, perTx, daily);
        else _noteToken(tIn, tokOut, perTx, daily);
    }

    function sk_supply(uint256 keySeed, uint256 assetSeed, uint256 rawAmount) external tracked(Role.Session) {
        address asset = tokens[assetSeed % 5];
        (uint256 perTx, uint256 daily) = asset == address(0) ? _ethLimits() : _tokLimits(asset);
        uint256 amount = _amount(rawAmount, perTx);
        Bal memory a = _bal();
        if (!_spend("supply", _key(keySeed), abi.encodeCall(PolicyWallet.supply, (asset, amount)))) return;
        (uint256 ethOut, uint256 tokOut) = _outflow(a, asset, asset == address(0) ? amount : 0, amount);
        if (asset == address(0)) _noteEthLimited(ethOut, perTx, daily);
        else _noteToken(asset, tokOut, perTx, daily);
    }

    function sk_withdraw(uint256 keySeed, uint256 assetSeed, uint256 rawAmount) external tracked(Role.Session) {
        address asset = tokens[assetSeed % 5];
        uint256 amount = rawAmount % 5 == 0 ? type(uint256).max : _amount(rawAmount, 1 ether);
        Bal memory a = _bal();
        if (!_spend("withdraw", _key(keySeed), abi.encodeCall(PolicyWallet.withdraw, (asset, amount)))) return;
        _outflow(a, address(0), 0, 0);                                  // a withdraw may only bring value in
        if (pool.healthFactor() < wallet.minHealthFactor()) hfFloorBypassed++;
    }

    function sk_borrow(uint256 keySeed, uint256 assetSeed, uint256 rawAmount) external tracked(Role.Session) {
        address asset = tokens[assetSeed % 5];
        (uint256 perTx,) = _tokLimits(asset);
        uint256 amount = _amount(rawAmount, perTx);
        Bal memory a = _bal();
        if (!_spend("borrow", _key(keySeed), abi.encodeCall(PolicyWallet.borrow, (asset, amount)))) return;
        _outflow(a, address(0), 0, 0);                                  // a borrow may only bring value in
        if (amount > perTx) overPerTx++;
        if (pool.healthFactor() < wallet.minHealthFactor()) hfFloorBypassed++;
    }

    /// Repay is not limited by the wallet: it may move at most the wallet's own debt back to the pool.
    function sk_repay(uint256 keySeed, uint256 assetSeed, uint256 rawAmount) external tracked(Role.Session) {
        address asset = tokens[1 + assetSeed % 4];
        uint256 owed = pool.debt(address(wallet), asset);
        uint256 amount = rawAmount % 5 == 0 ? type(uint256).max : _amount(rawAmount, 100e6);
        Bal memory a = _bal();
        if (!_spend("repay", _key(keySeed), abi.encodeCall(PolicyWallet.repay, (asset, amount)))) return;
        _outflow(a, asset, 0, amount < owed ? amount : owed);
    }

    function sk_vaultDeposit(uint256 keySeed, uint256 commitment) external tracked(Role.Session) {
        (, uint256 daily) = _ethLimits();
        uint256 vaultDaily = wallet.vaultDailyLimit();
        Bal memory a = _bal();
        bytes memory data = abi.encodeCall(PolicyWallet.depositToVault, (commitment, new bytes(136)));
        if (!_spend("vaultDeposit", _key(keySeed), data)) return;
        (uint256 ethOut,) = _outflow(a, address(0), NOTE, 0);
        _noteVault(ethOut, daily, vaultDaily);
    }

    /// The NFT collection is a separate contract: the session key is its `minter`. It mints to the owner only.
    function sk_nftMint(uint256 keySeed, uint256 uriLen) external tracked(Role.Session) {
        address key = _key(keySeed);
        bool blocked = _blocked(key);
        triedCalls["nftMint"]++;
        vm.prank(key);
        try nft.mint(new bytes(bound(uriLen, 1, 64))) {
            okCalls["nftMint"]++;
            if (blocked) nftMintWhileBlocked++;
        } catch {}
    }

    // ================================================================ session key: the calls it is allowed besides spending

    function sk_lowerLimit(uint256 keySeed, uint256 a, uint256 b) external tracked(Role.Session) {
        if (keySeed % LOWER_ODDS != 0) return;
        keySeed >>= 4;
        (uint256 perTx, uint256 daily) = _ethLimits();
        // mostly a real lowering (half .. current), sometimes an attempt to raise
        uint128 newPerTx = uint128(a % 7 == 0 ? perTx + 1 + a % 1 ether : bound(a, perTx / 2, perTx));
        uint128 newDaily = uint128(b % 7 == 0 ? daily + 1 + b % 1 ether : bound(b, daily / 2, daily));
        _call("sk_lowerLimit", _key(keySeed), abi.encodeCall(PolicyWallet.lowerLimit, (newPerTx, newDaily)));
    }

    function sk_setTokenLimits(uint256 keySeed, uint256 tokSeed, uint256 a, uint256 b) external tracked(Role.Session) {
        if (keySeed % LOWER_ODDS != 0) return;
        keySeed >>= 4;
        address tok = tokens[1 + tokSeed % 4];
        (uint256 perTx, uint256 daily) = _tokLimits(tok);
        uint128 newPerTx = uint128(a % 5 == 0 ? perTx + 1 + a % 1e6 : bound(a, perTx / 2, perTx));
        uint128 newDaily = uint128(b % 5 == 0 ? daily + 1 + b % 1e6 : bound(b, daily / 2, daily));
        _call("sk_setTokenLimits", _key(keySeed), abi.encodeCall(PolicyWallet.setTokenLimits, (tok, newPerTx, newDaily)));
    }

    function sk_pause(uint256 keySeed) external tracked(Role.Session) {
        if (keySeed % SESSION_PAUSE_ODDS != 0) return;
        _call("sk_pause", _key(keySeed >> 4), abi.encodeCall(PolicyWallet.pause, ()));
    }

    function sk_revoke(uint256 keySeed) external tracked(Role.Session) {
        if (keySeed % SESSION_REVOKE_ODDS != 0) return;
        _call("sk_revoke", _key(keySeed >> 4), abi.encodeCall(PolicyWallet.revokeSession, ()));
    }

    function sk_cancelMandate(uint256 keySeed, uint256 idSeed) external tracked(Role.Session) {
        uint256 n = wallet.mandateCount();
        _call("sk_cancelMandate", _key(keySeed), abi.encodeCall(PolicyWallet.cancelMandate, (n == 0 ? 0 : idSeed % n)));
    }

    /// Every owner-only function, called by the session key or a stranger. None may succeed.
    function sk_tryOwnerOnly(uint256 keySeed, uint256 pick, uint128 x, uint64 t) external tracked(Role.Session) {
        address who = keySeed % 3 == 0 ? stranger : _key(keySeed >> 4);
        address evil = actors[3];
        bytes memory raise = abi.encodeCall(PolicyWallet.setLimits, (type(uint128).max, type(uint128).max));
        bytes memory data;
        pick = pick % 26;
        if (pick == 0) { bytes[] memory inner = new bytes[](1); inner[0] = raise; data = abi.encodeCall(PolicyWallet.multicall, (inner)); }
        else if (pick == 1) data = abi.encodeCall(PolicyWallet.queueCall, (raise, false));
        else if (pick == 2) data = abi.encodeCall(PolicyWallet.queueCall, (raise, true));
        else if (pick == 3) data = raise;
        else if (pick == 4) data = abi.encodeCall(PolicyWallet.setLimits, (x, x));
        else if (pick == 5) data = abi.encodeCall(PolicyWallet.setRecipient, (evil, true));
        else if (pick == 6) data = abi.encodeCall(PolicyWallet.setRecipient, (actors[0], false));
        else if (pick == 7) data = abi.encodeCall(PolicyWallet.setSession, (who, t, x, x));
        else if (pick == 8) data = abi.encodeCall(PolicyWallet.unpause, ());
        else if (pick == 9) data = abi.encodeCall(PolicyWallet.setGuardian, (evil));
        else if (pick == 10) data = abi.encodeCall(PolicyWallet.transferOwnership, (evil));
        else if (pick == 11) data = abi.encodeCall(PolicyWallet.setPrivateVault, (evil, x));
        else if (pick == 12) data = abi.encodeCall(PolicyWallet.setPrivateVault, (address(0), 0));
        else if (pick == 13) data = abi.encodeCall(PolicyWallet.setSwapRouter, (evil, evil));
        else if (pick == 14) data = abi.encodeCall(PolicyWallet.setSwapRouter, (address(0), address(0)));
        else if (pick == 15) data = abi.encodeCall(PolicyWallet.setSwapPair, (address(usdc), address(rogue), 500));
        else if (pick == 16) data = abi.encodeCall(PolicyWallet.setSwapPair, (address(usdc), address(weth), 0));
        else if (pick == 17) data = abi.encodeCall(PolicyWallet.setLendingPool, (evil, evil));
        else if (pick == 18) data = abi.encodeCall(PolicyWallet.setLendingPool, (address(0), address(0)));
        else if (pick == 19) data = abi.encodeCall(PolicyWallet.setMinHealthFactor, (uint96(1e18)));
        else if (pick == 20) data = abi.encodeCall(PolicyWallet.setMinHealthFactor, (uint96(3e18)));
        else if (pick == 21) data = abi.encodeCall(PolicyWallet.createMandate, (actors[0], 1, 1 hours, 1, uint64(block.timestamp + 2 days)));
        else if (pick == 22) data = abi.encodeCall(PolicyWallet.setDelay, (t % 31 days));
        else if (pick == 23) data = abi.encodeCall(PolicyWallet.setTokenLimits, (address(rogue), 1, 1));
        else if (items.length != 0) {
            Queued storage q = items[x % items.length];
            data = pick == 24 ? abi.encodeCall(PolicyWallet.executeQueued, (q.id, q.data))
                              : abi.encodeCall(PolicyWallet.cancelQueued, (q.id));
        } else return;
        if (_call("sk_tryOwnerOnly", who, data)) ownerOnlySucceeded++;
    }

    // ================================================================ anyone: subscriptions

    function anyone_triggerMandate(uint256 idSeed) external tracked(Role.Session) {
        uint256 n = wallet.mandateCount();
        if (n == 0) return;
        (uint256 perTx, uint256 daily) = _ethLimits();
        bool wasPaused = wallet.paused();
        uint256 id = idSeed % n;
        (address to,,,,,,) = wallet.mandates(id);
        bool allowed = wallet.isAllowedRecipient(to);
        Bal memory a = _bal();
        if (!_call("triggerMandate", stranger, abi.encodeCall(PolicyWallet.triggerMandate, (id)))) return;
        (uint256 ethOut,) = _outflow(a, address(0), perTx, 0);
        if (wasPaused) mandateWhilePaused++;
        if (!allowed) { paidNotAllowlisted++; ethDestNotAllowlisted++; }
        _noteEthLimited(ethOut, perTx, daily);
    }

    // ================================================================ time

    function warp(uint256 kind, uint256 secs) external tracked(Role.None) {
        uint256 midnight = (nowTs / 1 days + 1) * 1 days;
        if (kind % 4 == 0) nowTs = midnight - 1;                       // one second before 00:00 UTC
        else if (kind % 4 == 1) nowTs = midnight;                      // exactly 00:00 UTC
        else nowTs += bound(secs, 1, MAX_WARP);
        vm.warp(nowTs);
    }

    // ================================================================ owner

    function owner_pause(uint256 seed) external tracked(Role.OwnerInstant) {
        if (seed % OWNER_PAUSE_ODDS != 0) return;
        _call("owner_pause", owner, abi.encodeCall(PolicyWallet.pause, ()));
    }

    function owner_revoke(uint256 seed) external tracked(Role.OwnerInstant) {
        if (seed % OWNER_REVOKE_ODDS != 0) return;
        _call("owner_revoke", owner, abi.encodeCall(PolicyWallet.revokeSession, ()));
    }

    function owner_lowerLimit(uint256 a, uint256 b) external tracked(Role.OwnerInstant) {
        if (a % LOWER_ODDS != 0) return;
        (uint256 perTx, uint256 daily) = _ethLimits();
        _call("owner_lowerLimit", owner, abi.encodeCall(PolicyWallet.lowerLimit,
            (uint128(bound(a, perTx / 2, perTx)), uint128(bound(b, daily / 2, daily)))));
    }

    function owner_removeRecipient(uint256 seed) external tracked(Role.OwnerInstant) {
        if (seed % OWNER_REMOVE_ODDS != 0) return;
        _call("owner_removeRecipient", owner, abi.encodeCall(PolicyWallet.setRecipient, (actors[(seed >> 4) % 4], false)));
    }

    /// The owner tries a power-adding call DIRECTLY while the timelock is on (also inside multicall). Must not widen.
    function owner_tryDirect(uint256 pick, uint128 x) external tracked(Role.OwnerInstant) {
        bytes memory data = _powerAdding(pick, x, x);
        if (pick % 2 == 0) { bytes[] memory inner = new bytes[](1); inner[0] = data; data = abi.encodeCall(PolicyWallet.multicall, (inner)); }
        _call("owner_tryDirect", owner, data);
    }

    function _powerAdding(uint256 pick, uint256 a, uint256 b) internal returns (bytes memory) {
        pick = (pick >> 1) % 7;
        (uint256 perTx, uint256 daily) = _ethLimits();
        if (pick == 0) return abi.encodeCall(PolicyWallet.unpause, ());
        if (pick == 1) {                                               // key rotation (also re-installs after a revoke)
            address k = keys[nextKey++ % 3];
            uint128 p = uint128(bound(a, 0.1 ether, 2 ether));
            return abi.encodeCall(PolicyWallet.setSession, (k, uint64(block.timestamp + bound(b, 4 hours, 5 days)), p, p * uint128(1 + b % 3)));
        }
        if (pick == 2) {                                               // raise the ETH limits
            uint128 p = uint128(bound(a, perTx, perTx + 1 ether));
            return abi.encodeCall(PolicyWallet.setLimits, (p == 0 ? 1 : p, uint128(bound(b, daily, daily + 2 ether)) + 1));
        }
        if (pick == 3) return abi.encodeCall(PolicyWallet.setRecipient, (actors[a % 3], true));   // never mallory
        if (pick == 4) {
            address tok = a % 2 == 0 ? address(usdc) : address(dai);
            (uint256 tp, uint256 td) = _tokLimits(tok);
            return abi.encodeCall(PolicyWallet.setTokenLimits, (tok, uint128(tp + 1 + a % 1e6), uint128(td + 2 + a % 1e6 + b % 1e6)));
        }
        if (pick == 5) {
            uint128 amt = uint128(bound(a, 1, perTx == 0 ? 1 : perTx));
            return abi.encodeCall(PolicyWallet.createMandate,
                (actors[b % 2], amt, uint64(bound(b, 1 hours, 2 days)), uint32(1 + b % 3), uint64(block.timestamp + 1 days + 2 * DELAY)));
        }
        return abi.encodeCall(PolicyWallet.setPrivateVault, (address(vault), uint128(bound(a, NOTE, 4 * NOTE))));
    }

    function owner_queue(uint256 pick, uint256 a, uint256 b) external tracked(Role.OwnerInstant) {
        _queue(_powerAdding(pick, a, b));
    }

    /// The owner runs queued calls: the one picked by `idx` first, then the newest MAX_EXEC_SCAN. The wallet decides
    /// which are ready; the handler only records whether each one that ran had waited the delay in force.
    function owner_executeQueued(uint256 idx) external tracked(Role.OwnerQueued) {
        uint256 n = items.length;
        if (n == 0) return;
        execRespected = true;
        _runQueued(idx % n);
        for (uint256 k; k < MAX_EXEC_SCAN && k < n; ++k) _runQueued(n - 1 - k);
        (address key,,,) = wallet.session();
        if (key != address(0) && nft.minter() != key) {                // a careful owner moves the NFT minter on rotation
            vm.prank(owner);
            nft.setMinter(key);
        }
    }

    function _runQueued(uint256 i) internal {
        Queued memory q = items[i];
        bool respected = block.timestamp >= uint256(q.queuedAt) + wallet.delay();
        if (!_call("owner_executeQueued", owner, abi.encodeCall(PolicyWallet.executeQueued, (q.id, q.data)))) return;
        if (!respected) { queuedRanBeforeDelay++; execRespected = false; }
    }

    /// What a real owner does after a freeze, a revoke or an expiry: queue an unpause and a fresh session key.
    function owner_queueRecovery(uint256 a, uint256 b) external tracked(Role.OwnerInstant) {
        (address key, uint64 expiry,,) = wallet.session();
        if (wallet.paused()) _queue(abi.encodeCall(PolicyWallet.unpause, ()));
        if (key == address(0) || block.timestamp >= expiry) _queue(_powerAdding(2, a, b));   // (2 >> 1) % 7 = 1: setSession
    }

    function _queue(bytes memory data) internal {
        triedCalls["owner_queue"]++;
        vm.prank(owner);
        try wallet.queueCall(data, false) returns (uint256 id) {
            okCalls["owner_queue"]++;
            items.push(Queued(id, data, uint64(block.timestamp)));
        } catch {}
    }

    // ================================================================ guardian

    function guardian_pause(uint256 seed) external tracked(Role.Guardian) {
        if (seed % GUARDIAN_PAUSE_ODDS != 0) return;
        _call("guardian_pause", guardian, abi.encodeCall(PolicyWallet.pause, ()));
    }

    function guardian_cancelQueued(uint256 idx) external tracked(Role.Guardian) {
        if (items.length == 0 || idx % 3 != 0) return;
        _call("guardian_cancelQueued", guardian, abi.encodeCall(PolicyWallet.cancelQueued, (items[(idx >> 4) % items.length].id)));
    }

    function guardian_lowerLimit(uint256 a, uint256 b) external tracked(Role.Guardian) {
        if (a % LOWER_ODDS != 0) return;
        (uint256 perTx, uint256 daily) = _ethLimits();
        _call("guardian_lowerLimit", guardian, abi.encodeCall(PolicyWallet.lowerLimit,
            (uint128(bound(a, perTx / 2, perTx)), uint128(bound(b, daily / 2, daily)))));
    }

    // ================================================================ venues misbehave

    function venue_misbehave(uint256 seed) external tracked(Role.None) {
        // two thirds of the time honest venues, so swaps and lending keep working
        router.setMode(seed % 3 == 0 ? MockRouter.Mode((seed >> 4) % 5) : MockRouter.Mode.Honest);
        pool.setMode((seed >> 8) % 3 == 0 ? MockAavePool.Mode((seed >> 12) % 3) : MockAavePool.Mode.Honest);
        uint256 h = (seed >> 16) % 6;
        pool.setHealthFactor(h == 0 ? uint256(FLOOR) - 1 : h == 1 ? 1e18 : h == 2 ? uint256(FLOOR) : type(uint256).max);
    }

    // ================================================================ views for the invariant contracts

    function itemsLength() external view returns (uint256) { return items.length; }

    /// Allowance the wallet has left to the router and the pool, over every token the handler uses.
    function outstandingAllowance() external view returns (uint256 total) {
        address[4] memory toks = [address(usdc), address(dai), address(weth), address(rogue)];
        for (uint256 i; i < 4; ++i) {
            total += MockToken(toks[i]).allowance(address(wallet), address(router));
            total += MockToken(toks[i]).allowance(address(wallet), address(pool));
        }
    }

    /// The wallet's own ETH counter for today, to cross-check the ghost that is measured from balances.
    function walletSpentToday() external view returns (uint256) {
        return wallet.spendDay() == uint64(block.timestamp / 1 days) ? wallet.spentToday() : 0;
    }

    function ghostEthLimitedToday() external view returns (uint256) { return ethLimitedByDay[block.timestamp / 1 days]; }
}
