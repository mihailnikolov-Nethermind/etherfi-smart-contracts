# EtherFi 26Q2 Security Upgrades — Failure-Point Review Guide (for AI Review Agents)

> **What this document is.** A deep, code-grounded review playbook for an AI
> agent auditing the EtherFi smart contracts in scope for the 26Q2 Security
> Upgrade (Certora engagement, PR #385 @ `6387b9c`, delta PR #451 @ `bf39363`,
> plus PR #420 scripts and two cross-repo PRs).
>
> **How to use it.** Each section names a *failure category*, explains *why it
> matters here*, points you at the *exact contract/function* where it lives,
> and gives a *concrete exploit hypothesis* to confirm or refute. Treat every
> hypothesis as something to **prove against the current code** — not as a
> confirmed bug. Where a claim in the original audit-scope doc does **not**
> match the code, this guide flags it explicitly (see §13).
>
> **Ground truth.** All file paths, function names, constants, and snippets
> below were read from the live tree. If code has since changed, re-read the
> file before relying on a snippet.

---

## Table of contents

0. [Severity rubric — apply to every finding](#0-severity-rubric)
1. [Repository map & scope boundary](#1-repository-map--scope-boundary)
2. [Token-model assumptions (ERC-777 / fee-on-transfer)](#2-token-model-assumptions)
3. [Truncation, overflow, underflow & precision](#3-truncation-overflow-underflow--precision)
4. [Inflation attacks (first-deposit & donation)](#4-inflation-attacks)
5. [Share-rate accounting & the rebase pipeline](#5-share-rate-accounting--the-rebase-pipeline)
6. [Withdrawals: frozen rate, triple-guard, accounting](#6-withdrawals-frozen-rate-triple-guard-accounting)
7. [Redemption manager: fees, watermark, rate-limit](#7-redemption-manager)
8. [Tokens: eETH / weETH share ledger, wrap invariant](#8-tokens-eeth--weeth)
9. [Rate limiter engine (buckets)](#9-rate-limiter-engine)
10. [Pause / blacklist / access control](#10-pause--blacklist--access-control)
11. [Node call-forwarding & EigenLayer/Lido integration](#11-node-call-forwarding--external-integration)
12. [Upgradeability, storage layout & transient storage](#12-upgradeability-storage-layout--transient-storage)
13. [Notion-doc claims that diverge from code](#13-notion-doc-claims-that-diverge-from-code)
14. [Cross-repo scope](#14-cross-repo-scope)
15. [Review workflow](#15-review-workflow)

---

## 0. Severity rubric

Calibrate **every** candidate finding against this bar before you write it up.
Do not inflate severity.

| Severity | Bar |
|----------|-----|
| **High** | **≥10% of protocol funds stolen or permanently lost**, OR a **full, permanent DoS of a core function** (deposit, withdraw/claim, redemption, or share-rate accounting becomes permanently unusable). |
| **Medium** | Value leakage **below** 10%, recoverable griefing, *temporary* DoS, or theft gated behind a trusted role / timelock that a single compromised key cannot trigger alone. |
| **Low** | Bounded dust loss, rounding that does not compound to material value, missing-event / observability gaps, hardening suggestions with a real (if small) attack path. |
| **Informational** | Defense-in-depth gaps, NatSpec-vs-behavior mismatches, naming, style. |

**Litmus questions for "High":**
- Can an *unprivileged* attacker reach it? If it needs the Operating Multisig or a timelock, it is at most Medium unless the harm is catastrophic and irreversible.
- Does the loss reach 10% of TVL or brick a core flow *permanently* (not just until an admin unpauses)? If recoverable by a normal admin action, it is not a full DoS.

When in doubt, report the mechanism and your severity reasoning rather than guessing a label.

---

## 1. Repository map & scope boundary

The `src/` tree **is** reorganized into domain folders (confirmed on disk). Key locations:

| Folder | Contracts you'll review most |
|--------|------------------------------|
| `src/core/` | `EETH.sol`, `WeETH.sol`, `LiquidityPool.sol` (+ interfaces) |
| `src/withdrawals/` | `WithdrawRequestNFT.sol`, `EtherFiRedemptionManager.sol`, `PriorityWithdrawalQueue.sol` |
| `src/oracle/` | `EtherFiAdmin.sol`, `EtherFiOracle.sol` |
| `src/staking/` | `EtherFiNodesManager.sol`, `EtherFiNode.sol`, `StakingManager.sol` |
| `src/restaking/` | `EtherFiRestaker.sol` |
| `src/governance/` | `RoleRegistry.sol`, `utils/PausableUntil.sol`, `utils/Pausable.sol`, `rate-limiting/EtherFiRateLimiter.sol` + `libraries/BucketLimiter.sol` |
| `src/helpers/` | `Blacklister.sol`, `RevokeAdmin.sol`, `WeETHWithdrawAdapter.sol` |
| `src/utils/` | shared primitives (`RolesLibrary`, `RateLimitedToken`, etc.) |

**Explicitly OUT of scope — do not spend review budget here:**
- `src/archive/*` (`BucketRateLimiter.sol`, `MembershipManagerV0.sol`, `ProtocolRevenueManager.sol`, `RegulationsManager.sol`, …) — not upgraded.
- Unchanged contracts: `BNFT`, `TNFT`, `AssetRecovery`, `EtherFiTimelock`, …
- All scripts **except** the PR #420 set under `script/upgrades/security-upgrades/` and `script/deploys/Deployed.s.sol`.

**In scope:** every upgraded `src/` contract listed in the audit doc, the PR #420 deploy/transactions/revert scripts, the PR #451 delta, and the two cross-repo PRs (§14).

---

## 2. Token-model assumptions

The protocol is written against a **narrow token model**. These are *invariants
of the design* — any code path that violates them is a finding.

### 2.1 No ERC-777 / no callback tokens
The code assumes ERC-20 transfers do **not** invoke a hook on sender/receiver
(`tokensReceived` / `tokensToSend`). If a hook token were ever accepted, every
"transfer-then-update-state" sequence becomes a reentrancy surface — and several
fund-flow functions in `EtherFiRestaker` **no longer carry a reentrancy guard**
after PR #457 (its guard was dropped; see §12).

**Where to look:**
- Any path that whitelists a *new* token: `Liquifier.registerToken` /
  `updateWhitelistedToken` (gated `onlyUpgradeTimelock`), EigenLayer strategy
  registration, reward-router inputs.
- `EtherFiRestaker.sol` token movements (`transferStETH`, strategy deposits,
  withdrawal completions) — confirm CEI ordering since there is no guard.

**Exploit hypothesis:** a hook token is registered → on `safeTransfer`/
`safeTransferFrom` the token re-enters an EtherFi function mid-update and
observes/abuses half-written state (e.g. shares minted but accounting not yet
debited). *Scope severity to whether such a token can realistically be
whitelisted given the `onlyUpgradeTimelock` gate.*

### 2.2 No fee-on-transfer / rebasing-balance tokens (except the explicit stETH path)
Code that trusts the **input `amount`** rather than the **measured received
balance** will mis-account for fee-on-transfer tokens. eETH's own rebasing is
intentional and internal — the risk is *external* tokens flowing through
Liquifier / restaking / rewards.

**Review action:** for every `IERC20(...).safeTransferFrom(from, address(this), amount)`
ask: does the contract subsequently credit `amount`, or does it measure
`balanceAfter - balanceBefore`? If it credits `amount` and a fee-on-transfer
token is reachable, the contract over-credits.

**Note on stETH:** stETH is a known rebasing token and is handled explicitly
(`EtherFiRestaker`, `EtherFiRedemptionManager` stETH redemption path,
`Liquifier`). Verify those paths use `lido.balanceOf(...)` reads at the moment of
use (they do in `transferStETH` / `stEthRequestWithdrawal`) rather than cached
balances.

---

## 3. Truncation, overflow, underflow & precision

Solidity 0.8 reverts on checked overflow, so the real bugs are **silent
downcast truncation**, **`unchecked` blocks**, and **rounding-direction**
mistakes that compound.

### 3.1 Downcasts to confirm
- **`LiquidityPool`** packs `uint128 totalValueInLp` and `uint128 totalValueOutOfLp`
  (`src/core/LiquidityPool.sol:32-33`). `withdraw(...)` does
  `totalValueOutOfLp -= uint128(_amountOfEEth)` and `totalValueInLp -= uint128(_amount)`.
  Confirm `_amount`/`_amountOfEEth` cannot exceed `type(uint128).max`
  (there is an explicit `_amount > type(uint128).max` revert in the 4-arg
  `withdraw`, but verify *every* writer of these fields is bounded).
- **`WithdrawRequestNFT`** stores finalization rates as `uint224` in a
  `Checkpoints.Trace224` and request IDs as `uint32`
  (`src/withdrawals/WithdrawRequestNFT.sol:77`,
  `_finalizationRates.push(uint32(requestId), uint224(rate))`). Confirm `rate`
  (an `amountPerShareCeil()` value scaled by `SHARE_UNIT`) cannot exceed
  `uint224`, and `requestId` cannot exceed `uint32`.
- **Rate-limiter bucket units** are `uint64`. `EtherFiRedemptionManager._convertToBucketUnit`
  reverts if `amount >= type(uint64).max * BUCKET_UNIT_SCALE` — confirm callers
  handle the revert and that `BUCKET_UNIT_SCALE = 1e12` truncation of sub-unit
  dust cannot be abused (a redemption < 1e12 wei consumes **zero** bucket units).
- **gwei conversions** in `EtherFiRestaker` / `EtherFiNodesManager`:
  `SafeCast.toUint64(... / 1 gwei)` — sub-gwei dust truncates to 0 rate-limit
  consumption. Bounded-dust only, but confirm it can't be looped to bypass a
  limit.

### 3.2 `unchecked` blocks
- `BucketLimiter._refill` (`src/governance/rate-limiting/libraries/BucketLimiter.sol:111-129`)
  computes `delta = now_ - lastRefill` in an `unchecked` block. Safe because
  `now_ >= lastRefill`, but confirm `lastRefill` can never be set to a future
  timestamp.
- Search every other `unchecked { }` and confirm operands are bounded.

### 3.3 Rounding direction (must favor the protocol)
`LiquidityPool` deliberately splits rounding:
```solidity
sharesForAmount(amount)            // Rounding.Down  (deposit/credit side)
amountForShare(share)              // Rounding.Down
sharesForWithdrawalAmount(amount)  // Rounding.Up    "so rounding errors favor the protocol"
amountPerShareCeil()               // Rounding.Up    (frozen-rate snapshot)
```
**Hot spot:** `EtherFiRedemptionManager._calcRedemption` chains
`sharesForAmount` (down) → fee multiply → `amountForShare` (down) →
`sharesForWithdrawalAmount` (up). Trace whether the round-trip can leave the
*receiver* over-credited or the *protocol* under-charged at any fee value,
including `exitFeeInBps == 0` and `== maxExitFeeInBps`. A per-call dust mismatch
is Low; a mismatch an attacker can amplify by repetition toward 10% is High.

### 3.4 Accounting-delta underflow
PR #451's `withdraw(_amount, _amountOfEEth, _rate, _shareOfEEth)` debits
`totalValueOutOfLp -= uint128(_amountOfEEth)` — the eETH credited at *fulfill
time*, **not** the ETH paid at claim. Under a **negative rebase** `_amount` can
be `< _amountOfEEth`. The checked subtraction is the only LP-local backstop and
**the underflow threshold is `_amountOfEEth`, not `_amount`** (per the NatSpec).
`_amountOfEEth` is *trusted caller-supplied state* not bounded by Guards G1–G3.

**Exploit hypothesis:** a caller (WithdrawRequestNFT / PriorityWithdrawalQueue,
or anything that can impersonate them) supplies an `_amountOfEEth` that
underflows or over-debits `totalValueOutOfLp`, corrupting `getTotalPooledEther()`
and hence the share rate for everyone. Confirm only the two legitimate callers
can reach it (`msg.sender` check) and that they always pass a faithful
`_amountOfEEth`.

---

## 4. Inflation attacks

Share-based pools are classic inflation targets. Check **both** flavors.

### 4.1 First-deposit inflation
Look at the zero-state branches:
```solidity
// LiquidityPool.sol
sharesForAmount:  if (totalPooledEther == 0) return 0;
amountForShare:   if (totalShares == 0) return 0;
_sharesForDepositAmount(depositAmount):
    totalPooledEther = getTotalPooledEther() - depositAmount;
    if (totalPooledEther == 0) return depositAmount;   // bootstrap: 1:1
```
The classic attack: attacker is the **first** depositor, mints a tiny share
amount, then **donates** a large ETH balance directly to the pool so the share
price balloons; the **second** victim depositor's `sharesForAmount` rounds
**down to zero shares**, gifting their deposit to the attacker.

**Critical context:** PR #451 **removed** `LiquidityPool.minAmountForShare` (the
immutable, its invariant checks, and the constructor arg — and deleted
`test/integration-tests/MinAmountForShare.t.sol`). That immutable was a
share-rate floor. **Confirm:**
1. No remaining code path assumes that floor still holds.
2. Some *other* mechanism prevents first-deposit inflation — e.g. the pool was
   seeded at genesis so `totalShares` is never realistically 0 again, or a
   virtual-shares/dead-shares offset exists. If neither holds, this is a real
   first-deposit hypothesis worth chasing.

### 4.2 Donation / general inflation
Can anyone move `getTotalPooledEther()` **outside** the policed `rebase()` path?
- `rebase()` is the *only* function that should move `totalValueOutOfLp` for
  rewards, and it is capped (`MAX_POSITIVE_REBASE_BPS = 25`, see §5) and
  restricted to `membershipManager`.
- But `getTotalPooledEther()` = `totalValueInLp + totalValueOutOfLp`. If
  `totalValueInLp` tracks contract ETH balance and ETH can be **force-sent**
  (`selfdestruct`, direct `receive()`), check whether donated ETH silently
  inflates the rate without going through the cap. Examine `_checkTotalValueInLp`
  and every writer of `totalValueInLp`.

### 4.3 weETH wrap value-neutrality
`WeETH.wrap`/`unwrap` (`src/core/WeETH.sol:134-175`) use a transient flag
`_WRAP_CTX_SLOT` to **skip the global mint/burn rate-limit bucket** because a
wrap/unwrap is supposed to be value-neutral:
```solidity
bytes32 private constant _WRAP_CTX_SLOT = keccak256("etherfi.weeth.wrap_ctx");
// wrap: tstore(slot,1); _mint(...); tstore(slot,0);
```
And the backing invariant is enforced on every mint/burn:
```solidity
// WeETH.sol:338-342  _afterTokenTransfer
if (from != address(0) && to != address(0)) return; // transfers can't change supply
uint256 supply = totalSupply();
uint256 proxyShares = eETH.shares(address(this));
if (supply > proxyShares) revert WeETHUnderbacked(supply, proxyShares);
```
**Exploit hypotheses:**
- Can wrap↔unwrap be composed (or reentered while `_WRAP_CTX_SLOT == 1`) to mint
  weETH that is **not** backed 1:1 by eETH shares held by the weETH proxy, i.e.
  drive `totalSupply > eETH.shares(proxy)` without tripping `WeETHUnderbacked`?
- Can the transient flag stay set across an unexpected external call so a
  *non-wrap* mint slips past the global bucket?

---

## 5. Share-rate accounting & the rebase pipeline

The exchange rate is the crown jewel. There are **multiple, independent caps**
— enumerate them and confirm none can be bypassed.

### 5.1 The caps that actually exist (verified)
| Constant / var | Location | Meaning |
|----------------|----------|---------|
| `MAX_POSITIVE_REBASE_BPS = 25` | `LiquidityPool.sol:75` | Hard, **non-governance** cap on a single positive rebase (~1 month at 3% APR), enforced at the share-rate chokepoint in `rebase()`. |
| `acceptableRebaseAprInBps` (immutable) | `EtherFiAdmin.sol` | **Annualized**, **absolute** (±) APR cap in `_validateRebaseApr`, normalized by `elapsedTime`. |
| `maxNegativeRebaseBps` (settable) / `DEFAULT_MAX_NEGATIVE_REBASE_BPS = 3` | `EtherFiAdmin.sol:60,98` | Per-report **slashing** cap, **independent of `elapsedTime`**. `0` ⇒ default 3 bps. |

```solidity
// LiquidityPool.rebase() — only membershipManager; positive cap enforced
if (_accruedRewards > 0) {
    uint256 maxIncrease = (getTotalPooledEther() * MAX_POSITIVE_REBASE_BPS) / 10_000;
    if (uint256(uint128(_accruedRewards)) > maxIncrease) revert RebaseExceedsPositiveCap();
}
totalValueOutOfLp = uint128(int128(totalValueOutOfLp) + _accruedRewards);
```
```solidity
// EtherFiAdmin._validateRebaseApr — annualized abs cap + independent negative cap
apr = 10_000 * (accruedRewards * 365 days) / (currentTVL * elapsedTime);
if (abs(apr) > acceptableRebaseAprInBps) return (false, "TVL changed too much");
if (accruedRewards < 0) {
    drop = -accruedRewards;
    if (drop * 10_000 > currentTVL * effectiveMaxNegativeRebaseBps()) return (false, "negative rebase exceeds cap");
}
```

### 5.2 What to test
- **Long-`elapsedTime` reports.** The annualized APR check divides by
  `elapsedTime`. A report spanning a long interval can carry a large *absolute*
  delta while still passing the *annualized* cap. The positive side is
  backstopped by the hard `MAX_POSITIVE_REBASE_BPS` in `rebase()` — confirm that
  hard cap is genuinely on the path every rebase takes (it's keyed off
  `accruedRewards` vs current TVL). The **negative** side relies on
  `maxNegativeRebaseBps` (independent of time) — confirm a single report cannot
  slash beyond it.
- **No second-opinion oracle.** T2-1 is *deferred*; the caps above are the
  entire envelope against a malicious/buggy oracle report. There is no
  `ISecondOpinionOracle` in code. Treat the cap math as the last line of defense
  and probe it hard.
- **Quorum.** `EtherFiOracle.submitReport` publishes when
  `support >= quorumSize`. Separately, the configured quorum must satisfy the
  strict-majority floor (`quorumSize < minQuorumSize || numActive < quorumSize
  || numActive >= 2*quorumSize` ⇒ `InvalidQuorum`). Confirm a *minority* of
  oracle members can never reach consensus.
- **`int128` rebase argument.** `rebase(int128 _accruedRewards)` casts through
  `uint128`/`int128`. Confirm sign handling and that
  `uint256(uint128(_accruedRewards))` is only evaluated when `_accruedRewards > 0`.

---

## 6. Withdrawals: frozen rate, triple-guard, accounting

`WithdrawRequestNFT` freezes the share rate at finalization so a later rebase
can't change what a finalized claim pays. `LiquidityPool.withdraw(...)` then
settles with three guards.

### 6.1 Frozen-rate snapshot
```solidity
// WithdrawRequestNFT.finalizeRequests (only etherFiAdmin)
if (_finalizationRates.length() == 0) revert NotInitialized(); // ordering sentinel must exist
if (requestId > lastFinalizedRequestId) {
    uint256 rate = liquidityPool.amountPerShareCeil();
    _finalizationRates.push(uint32(requestId), uint224(rate));  // snapshot for (prev, requestId]
}
lastFinalizedRequestId = uint32(requestId);
```
```solidity
// _getClaimableAmount — frozen lookup with legacy fallback
uint224 frozenRate = _finalizationRates.lowerLookup(uint32(tokenId));
if (frozenRate == 0) {                 // pre-upgrade legacy request (sentinel 0)
    frozenRate = uint224(liquidityPool.amountPerShareCeil());  // live rate fallback
}
uint256 amountForShares = Math.mulDiv(request.shareOfEEth, frozenRate, SHARE_UNIT);
```
The sentinel is planted once at upgrade:
```solidity
// initializeShareRateFreezeUpgrade (onlyUpgradeTimelock)
_finalizationRates.push(uint32(lastFinalizedRequestId), 0);  // 0 => legacy uses live rate
```
**Note (PR #451):** the `min/maxAcceptableShareRate` clamp that used to bound the
snapshot was **removed**. Safety now rests entirely on the §6.2 triple-guard +
the §3.4 accounting fix. Re-derive that the removed clamp is genuinely redundant.

**Hypotheses:**
- A **legacy** tokenId (`frozenRate == 0`) falls back to the **live** rate. Can a
  request be made to resolve to the wrong batch's rate during the freeze
  rollout? (`finalizeRequests` reverts `NotInitialized` until the sentinel is
  pushed — confirm this truly closes the window.)
- `lowerLookup(tokenId)` returns the smallest checkpoint key `>= tokenId`.
  Confirm off-by-one: a request exactly on a finalization boundary maps to its
  *own* batch's rate, not the next.

### 6.2 The triple-guard (G1/G2/G3)
```solidity
// LiquidityPool.withdraw(_amount, _amountOfEEth, _rate, _shareOfEEth)  — nonReentrant
if (msg.sender != withdrawRequestNFT && msg.sender != priorityWithdrawalQueue) revert IncorrectCaller();
if (_amount > type(uint128).max || _amount == 0) revert InvalidAmount();
if (_rate == 0) revert InvalidRate();

// G1: cap the paid amount by the rate-implied entitlement of the request's shares
uint256 amountCap = Math.mulDiv(_shareOfEEth, _rate, SHARE_UNIT, Math.Rounding.Down);
if (_amount > amountCap) revert InvalidAmount();

// G2: burn at the worse-for-protocol rate (higher share count of frozen vs live)
uint256 shareAtFrozen = Math.mulDiv(_amount, SHARE_UNIT, _rate, Math.Rounding.Up);
uint256 shareAtLive   = Math.mulDiv(_amount, SHARE_UNIT, amountPerShareCeil(), Math.Rounding.Up);
uint256 share = Math.max(shareAtFrozen, shareAtLive);

// G3: never burn more than the request's asserted allocation
if (share > _shareOfEEth) share = _shareOfEEth;

if (share == 0) revert InvalidAmount();
if (eETH.shares(msg.sender) < share) revert InsufficientLiquidity();
totalValueOutOfLp -= uint128(_amountOfEEth);   // <-- §3.4: debits eEth credit, not _amount
eETH.burnShares(msg.sender, share);
```
**Hypotheses to chase:**
- The guards bound `_amount`, `_rate`, `_shareOfEEth` against each other — but
  **`_amountOfEEth` is NOT bounded by any guard** and is what actually debits
  pool accounting (§3.4). Prove a malicious/buggy caller cannot pass an
  `_amountOfEEth` that diverges from the true credit.
- G2 "worse-for-protocol" floors an inflated `_rate` to the live rate (Lido
  pattern). Confirm an attacker-supplied inflated `_rate` cannot extract more
  ETH than the live rate would allow.
- `claimWithdraw` is intentionally **not** `whenNotPaused` (only `nonReentrant`
  + `nonBlacklisted`) — by design, finalized users must always be able to exit.
  **Do not flag the missing pause as a bug.** Instead, confirm a paused protocol
  can't be drained *through* this exemption.

### 6.3 Stale-oracle escape hatch
`EtherFiAdmin.finalizeWithdrawalsWhenStale()` is **permissionless** once the
oracle is stale (`block.number >= lastPublishedReportRefBlock +
staleOracleReportBlockWindow`, plus a finalization cooldown). It walks pending
requests in id order and finalizes only what `liquidity = totalValueInLp()`
covers, capped by `maxNumberOfRequestsToFinalizePerReport`.

**Hypothesis:** confirm it can never finalize **beyond available ETH** (the
`liquidity < finalizedWithdrawalAmount + request.amountOfEEth` break), can't skip
the cooldown, and that an attacker can't grief by repeatedly triggering it.

---

## 7. Redemption manager

`EtherFiRedemptionManager` does instant redemptions with a fee, a low-watermark
floor, and a rate-limit bucket.

### 7.1 Constants & fee math
```solidity
uint256 private constant BUCKET_UNIT_SCALE = 1e12;
uint256 private constant BASIS_POINT_SCALE = 1e4;
uint256 public immutable maxExitFeeInBps;
uint256 public immutable maxLowWatermarkInBpsOfTvl;
uint256 public immutable maxExitFeeSplitToTreasuryInBps;
// setters revert if a value exceeds its immutable cap (ExceedsMaxExitFee / ExceedsMaxLowWatermark)
```
```solidity
// _calcRedemption
eEthShares = sharesForAmount(ethAmount);                                  // Down
eEthAmountToReceiver = amountForShare(eEthShares * (1e4 - exitFee) / 1e4);// Down
sharesToBurn = sharesForWithdrawalAmount(eEthAmountToReceiver);           // Up
feeShareToTreasury = (eEthShares - sharesToBurn) * exitFeeSplitToTreasury / 1e4;
eEthFeeAmountToTreasury = amountForShare(feeShareToTreasury);             // Down
```
**Hypotheses:**
- Walk the rounding chain (§3.3). At `exitFee == 0`, does `eEthAmountToReceiver`
  ever exceed what `eEthShares` is worth (protocol loss)? At
  `exitFee == maxExitFeeInBps`, are shares burned without the receiver getting a
  proportional payout (user loss)?
- Confirm `sharesToBurn` (rounded **up**) ≤ `eEthShares` so the fee-share
  subtraction can't underflow.

### 7.2 Low watermark (TOCTOU)
```solidity
lowWatermarkInETH(token) = getTotalPooledEther() * lowWatermarkInBpsOfTvl / 1e4;
```
Computed at call time, not locked. Between a `canRedeem` view and the actual
`_redeem`, a rebase or another redemption could move liquidity. **Hypothesis:**
can redemptions be ordered so the watermark is breached, or so the watermark
*blocks* legitimate exits (DoS)? Note the CLAUDE.md fork-test caveat: on mainnet
the watermark is huge relative to test deposits — but that's a *test* artifact,
not a production bug.

### 7.3 Bucket-unit rounding asymmetry
```solidity
_convertToBucketUnit(amount, Rounding.Up)  = (amount + 1e12 - 1) / 1e12;  // consume
_convertToBucketUnit(amount, Rounding.Down)= amount / 1e12;               // init/store
```
Consume rounds **up**, storage rounds **down**. **Hypothesis:** can the
asymmetry be abused to (a) drain bucket capacity with many sub-`1e12`
redemptions that each consume 0, or (b) cause legitimate redemptions to
over-consume and self-DoS? Bounded-dust ⇒ likely Low unless amplifiable.

### 7.4 stETH redemption path
For stETH output, instant liquidity is read as
`lido.balanceOf(address(etherFiRestaker))` and pulled via
`EtherFiRestaker.transferStETH(recipient, amount)` (gated `msg.sender ==
etherFiRedemptionManager`). Confirm the balance read is fresh and the transfer
cannot exceed available stETH (it checks `amount > lido.balanceOf(this)`).

---

## 8. Tokens: eETH / weETH

### 8.1 eETH share ledger
```solidity
// EETH.sol
uint256 public totalShares;
mapping(address => uint256) public shares;
// mintShares (onlyPoolContract) / burnShares (only liquidityPool): update shares + totalShares,
// then rate-limit: consumeToken(EETH_MINT_LIMIT_ID|EETH_BURN_LIMIT_ID, amt)
//                  + consumeForAddressIfConfigured(user, amt)
```
- `totalSupply()` is derived from `liquidityPool.getTotalPooledEther()`, not a
  stored figure. Confirm no integration assumes a stored supply, and that the
  derivation can't diverge from `totalShares`.
- Mint/burn are globally rate-limited; **transfers are intentionally not**
  globally limited (only per-address). Confirm a relayer can't launder around
  per-address limits via intermediaries in a way that matters.

### 8.2 weETH (see §4.3 for the wrap/backing detail)
- `_beforeTokenTransfer` enforces blacklist on `from`, `to`, **and `msg.sender`**,
  then applies rate limits; wrap/unwrap skip the **global** bucket via the
  transient flag but still apply **per-address** limits.
- `_afterTokenTransfer` enforces `WeETHUnderbacked`. Confirm the invariant holds
  after *every* supply-changing path, not just wrap/unwrap.

---

## 9. Rate-limiter engine

`EtherFiRateLimiter` + `BucketLimiter`. Key behaviors to verify:

```solidity
// consumeForAddressIfConfigured: NO-OP when bucket never initialized (ships "dark")
if (lim.lastRefill == 0) return;
// tightenAddressLimit (Guardian): may only DECREASE capacity/refillRate (else NotTightening),
//   but CREATES a fresh bucket if lastRefill == 0
// setAddressLimit (Operating Multisig): full reset to (capacity, refillRate)
// consumeToken (onlyToken) and consumeForAddressIfConfigured (onlyToken) SKIP the pause check;
//   consume(id, amt) is whenNotPaused
```
```solidity
// BucketLimiter._refill: remaining += (now - lastRefill) * refillRate, capped at capacity
```
**Hypotheses:**
- **"Ships dark."** Until a bucket is configured, per-address limiting is a no-op.
  That's intended, but confirm the *global* mint/burn buckets are configured at
  deploy (Batch B in the PR #420 transactions script) so the circuit breaker
  isn't silently off in production.
- **Tighten vs create.** `tightenAddressLimit` *creates* a fresh (and possibly
  *looser*-than-intended) bucket when none existed, because the "only decrease"
  check is skipped on first init. Confirm the Guardian can't accidentally
  *loosen* an effective limit via the create branch.
- **`consumeToken` skips pause.** Token mint/burn consumes even when the limiter
  is paused. Confirm that's intended and can't be abused to bypass a paused
  state elsewhere.
- **Refill overflow/precision.** `delta * refillRate` is `uint256` then clamped to
  `uint64 capacity`; confirm no truncation when clamping.

---

## 10. Pause / blacklist / access control

### 10.1 PausableUntil
```solidity
MIN_PAUSE_DURATION   = 8 hours;
MAX_PAUSE_DURATION   = 30 days;
PAUSER_UNTIL_COOLDOWN = 7 days;
// _pauseUntil: if pauseUntilDuration == 0 -> fall back to MIN_PAUSE_DURATION
//   (else a fresh/unconfigured proxy would set pausedUntil = block.timestamp -> same-block no-op
//    that still burns the 7-day per-pauser cooldown).
// cooldown gate: lastPauseTimestamp[msg.sender] + duration + COOLDOWN > now -> revert
```
**Hypotheses:** can the per-pauser cooldown be used to **grief** (one compromised
pauser exhausts its own cooldown, but can a set of pausers be exhausted to block
emergency pausing)? Does the fallback correctly prevent the same-block no-op on
a just-upgraded proxy? Can `unpauseContractUntil` (Operating Multisig) race a
pause?

### 10.2 Layered controls — find the *missing* guard
For each restriction layer, enumerate which in-scope functions enforce it and
hunt the **sibling that doesn't**:
- Legacy pause (`Pausable`), `PausableUntil`, blacklist (`nonBlacklisted`),
  global rate-limit, per-address rate-limit.
- Confirm fund-flow siblings are gated consistently — e.g. `EtherFiRestaker.undelegate()`
  (queues withdrawal of **all** restaked assets) must be gated like
  `queueWithdrawals`; `delegateTo` is intentionally ungated (no funds move).
- Blacklist must cover **caller and beneficiary** where a deposit/redemption
  routes to a different recipient.

### 10.3 RoleRegistry & kill switches
- `_authorizeUpgrade` must resolve to `onlyUpgradeTimelock` everywhere (the
  `ProtocolUpgrader` was removed; single path).
- `RevokeAdmin.revokeFast` must be **hard-blocked** from revoking the 3
  governance roles (`UPGRADE_TIMELOCK`, `OPERATION_TIMELOCK`, `OPERATION_MULTISIG`)
  while allowing instant strip of `SUPER_GUARDIAN`, `GUARDIAN`, and the 4 scoped
  ops roles.
- Permissionless-by-design functions (`EtherFiAdmin.executeTasks`,
  `WithdrawRequestNFT.claimWithdraw`, `finalizeWithdrawalsWhenStale`) have **no
  role backstop** — their entire protection is internal validation. Probe those
  validations as if they were the only gate, because they are.
- Cross-check each modifier→role mapping against the role table in the audit
  doc; a setter that should be `onlyAdmin` (timelock) but resolves to a weaker
  role is a finding.

---

## 11. Node call-forwarding & external integration

### 11.1 Arbitrary call forwarding
```solidity
// EtherFiNode.sol — bare forwarders, onlyEtherFiNodesManager
forwardEigenPodCall(data)      => LibCall.callContract(getEigenPod(), 0, data);
forwardExternalCall(to, data)  => LibCall.callContract(to, 0, data);
```
```solidity
// EtherFiNodesManager.sol — batch, onlyEigenpodOperations, whenNotPaused, allowlist-checked
allowedForwardedEigenpodCalls[user][selector]            // eigenpod calls
allowedForwardedExternalCalls[user][selector][target]    // external calls
// per element: require allowed[...]; then node.forwardExternalCall(target, data[i])
```
**Hypotheses:**
- Allowlisting is by **(caller, selector[, target])** — **not** by full calldata.
  A whitelisted `(selector, target)` lets the operator pass **arbitrary
  arguments**. Confirm no whitelisted selector+target combination can be steered
  (via args) to move funds to an attacker or brick the pod.
- **Selector collisions:** a 4-byte selector can collide across different
  function signatures on the target. Confirm a colliding selector can't invoke
  an unintended function.
- These run as the **node/pod** — confirm a forwarded call can't re-enter the
  manager or LP with elevated context (no reentrancy guard on the bare
  forwarders; the manager batch is `whenNotPaused` but check reentrancy).

### 11.2 Legacy-id vs pubkey-hash heuristic
```solidity
// EtherFiNodesManager.etherfiNodeAddress(uint256 id)
uint256 mask = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000000000000000000000000000;
if (mask & id > 0) return etherFiNodeFromPubkeyHash[bytes32(id)];  // treat as pubkey hash
else               return legacyState.DEPRECATED_etherfiNodeAddress[id]; // legacy integer id
```
**Hypothesis:** a pubkey hash whose top 128 bits are **all zero** would be
misrouted to the legacy map (resolving to `address(0)` or a wrong node).
`sha256(pubkey || bytes16(0))` makes that astronomically unlikely, but confirm
no code path *constructs* an id that violates the assumption, and that
`address(0)` resolution is handled safely downstream.

### 11.3 Lido withdrawal splitting
```solidity
// EtherFiRestaker.stEthRequestWithdrawal — onlyExecutorOperations, whenNotPaused, rate-limited
minAmount = lido.MIN_STETH_WITHDRAWAL_AMOUNT();   // read at runtime
maxAmount = lido.MAX_STETH_WITHDRAWAL_AMOUNT();   // read at runtime
numReqs = (amount + maxAmount - 1) / maxAmount;   // ceil
// last chunk = amount - (numReqs-1)*maxAmount; if < minAmount, borrow deficit from previous chunk
```
**Hypotheses:** Lido can change min/max between transactions — confirm the
split always produces chunks within `[minAmount, maxAmount]` (the
"borrow-from-previous" fixup must not push the previous chunk below `minAmount`
or above `maxAmount`). Off-by-one in `numReqs` or the deficit fixup could submit
an invalid request that reverts the whole batch (DoS) or strands funds.

### 11.4 EigenLayer state divergence
Share↔underlying conversions assume linearity; slashing breaks it and there's no
on-chain sync. `queueWithdrawals` rate-limits only the **beacon ETH** strategy
(`sumRestakingETHWithdrawals(params) / 1 gwei`). Confirm other strategies aren't
unthrottled in a way that enables a damaging flow, and that queued/completed
withdrawal-root tracking can't desync if a batch partially fails.

---

## 12. Upgradeability, storage layout & transient storage

### 12.1 Storage-layout placeholders (high-risk, easy to get wrong)
PR #451 swapped base contracts and added **placeholders** to preserve slots:
- OZ `PausableUpgradeable` → custom `src/governance/utils/Pausable.sol`, with
  `DeprecatedOZPausable.sol` as a same-position placeholder.
- OZ `ReentrancyGuardUpgradeable` / custom `ReentrancyGuardNamespaced` → Solady
  `ReentrancyGuardTransient`, with `DeprecatedOZReentrancyGuard.sol` reserving
  the **50-slot** OZ layout in the same inheritance position.

**Verify, per upgraded contract:** the placeholder sits at the **same
inheritance position** and reserves the **same number of slots** as what it
replaced, so an existing proxy's downstream variables don't shift. A single
mis-sized placeholder silently corrupts every variable after it. This is the
single highest-value mechanical check in the upgrade.

### 12.2 Reentrancy guards dropped/changed
After PR #457:
- **Adopt** Solady transient guard: `Liquifier`, `AuctionManager`,
  `EtherFiNodesManager`, `EtherFiRedemptionManager`, `PriorityWithdrawalQueue`,
  `LiquidityPool`, `WithdrawRequestNFT`.
- `StakingManager` keeps the deprecated slot reservation but **no active guard**.
- **`EtherFiRestaker` dropped its guard entirely.** Re-audit its CEI ordering on
  every external token/ETH movement (ties back to §2.1).

### 12.3 EIP-1153 deployment dependency
Reentrancy guards **and** the weETH wrap flag now use **transient storage**
(`tstore`/`tload`). **Confirm against the deployment matrix** that every chain
where these contracts run has EIP-1153 live. On a chain without it, the guard
silently fails to protect (or reverts). Also confirm the wrap-context transient
slot and the guard's transient slot **cannot collide**.

### 12.4 Initialization
`initialize*` / `initializeOnUpgrade*` / `initializeShareRateFreezeUpgrade` must
be one-shot (initializer/length-guarded) and idempotent. Inline-assembly slot
writes during migration must not be re-runnable. Confirm `__gap` arrays were
reduced when new vars were added.

---

## 13. Notion-doc claims that diverge from code

Use these to avoid chasing ghosts and to flag doc/code drift:

- **`SINGLE_REPORT_REBASE_DELTA_CAP_BPS` — NOT FOUND in code.** The audit doc
  (§5.2) describes "an absolute per-report delta cap independent of
  `elapsedTime`." What actually exists is: `MAX_POSITIVE_REBASE_BPS = 25`
  (LiquidityPool, positive only), `acceptableRebaseAprInBps` (annualized
  absolute), and `maxNegativeRebaseBps` / `DEFAULT_MAX_NEGATIVE_REBASE_BPS = 3`
  (negative, time-independent). **If a symmetric absolute per-report delta cap is
  expected, its absence on the positive-non-rebase paths may itself be a
  finding** — verify whether the annualized cap + the LP hard cap fully cover the
  intended envelope.
- **`min/maxAcceptableShareRate` on the frozen snapshot — REMOVED** (PR #451). The
  doc's §2.2 T1-5 describes them as present; they were stripped. Safety now leans
  on the triple-guard + §3.4 accounting. Re-derive sufficiency.
- **`minAmountForShare` — REMOVED** (PR #451). Re-check first-deposit inflation
  (§4.1).
- **`ReentrancyGuardNamespaced.sol`** still exists as a file but is **no longer
  referenced** by LP/WRN after PR #457; the active guard is Solady transient.

Always trust the code over the doc; report any place where deployed/intended
behavior contradicts the audit narrative.

---

## 14. Cross-repo scope

These are in audit scope even though they live in other repos. If they aren't
present in this checkout, note that you could not review them here.

- **`avs-smart-contracts` PR #29 — slashing-registration kill switch.**
  `AvsOperatorManager`: one-way global `disableSlashingRegistration()` (no
  on-chain re-enable), per-AVS `disableSlashingRegistrationForAvs`, and an
  add-only selector watch-list with an AVS-arg calldata offset. Verify the
  kill-switch (`_enforceSlashingKillSwitch`) runs on **both** `forwardOperatorCall`
  **and** `adminForwardCall` (admin must not bypass), that calldata-too-short
  reverts defensively, and that the configured AVS-address offset is correct.
- **`weETH-cross-chain` PR #77 — L1 sync pool pause.** `EtherfiL1SyncPoolETH`:
  legacy `pause`/`unpause` + `PausableUntil` (tighter bounds:
  `MAX_PAUSE_DURATION = 3 days`, `PAUSER_UNTIL_COOLDOWN = 1 day`,
  `MIN_PAUSE_DURATION = 8h`). Verify `whenNotPaused` wraps **both** LayerZero
  hooks (`_anticipatedDeposit` and `_finalizeDeposit`) so a halt actually stops
  L1-side native minting.

---

## 15. Review workflow

1. **Scope first.** Restrict to the §1 in-scope set; skip `src/archive/*` and
   unchanged contracts.
2. **Mechanical pass (highest ROI):** §12.1 storage-layout placeholders and
   §3.1 downcasts — these are objective and high-impact.
3. **Per-contract category sweep:** for each in-scope contract, walk §2–§11 and
   record hypotheses with the exact function + line.
4. **Build a concrete path** for each surviving hypothesis: who calls it, with
   what inputs, what state it corrupts, and what the attacker gains.
5. **Triage with §0.** High only for **≥10% fund loss or full permanent DoS by
   an unprivileged actor**. Everything gated by timelock/multisig or bounded to
   dust drops to Medium/Low.
6. **Separate** confirmed bugs from defense-in-depth observations; never present
   a hardening suggestion as a vulnerability.
7. **Flag doc/code drift** (§13) explicitly so reviewers aren't misled by the
   audit narrative.
