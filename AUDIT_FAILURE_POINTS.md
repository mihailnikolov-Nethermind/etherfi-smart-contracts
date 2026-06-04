# EtherFi 26Q2 Security Upgrades — Failure-Point Guide (for AI Review Agents)

> **Purpose.** This file is a *thinking checklist* for an AI agent reviewing the
> EtherFi smart contracts in scope for the 26Q2 Security Upgrade (Certora). It
> describes **general categories of failure** and *where to look*, rather than
> prescribing specific line-level bugs. Treat each item as a hypothesis to
> confirm or refute against the current code, not as a confirmed finding.

---

## 0. Severity rubric (apply this when triaging)

Calibrate every candidate finding against this bar before reporting it:

- **High severity** — only when the issue leads to **≥10% of funds stolen / permanently lost**, OR a **full denial-of-service of core functionality** (deposits, withdrawals, redemptions, or share-rate accounting made permanently unusable).
- **Medium / Low** — value leakage below the 10% threshold, recoverable griefing, temporary DoS, or issues gated behind trusted roles/timelocks.
- **Informational** — defense-in-depth gaps, missing events, naming, NatSpec-vs-behavior mismatches.

Do not inflate severity. A rounding-dust loss, a governance-only misconfiguration, or a temporary throttle is **not** High.

---

## 1. Token-model assumptions (treat as invariants, flag any violation)

The protocol is built on specific token assumptions. **Verify these hold and flag any code path that breaks them:**

- **No ERC-777 / no callback tokens.** The codebase assumes tokens do **not**
  have transfer hooks/callbacks. Look for any *newly accepted* token (Liquifier
  `registerToken`, restaking strategies, reward routers) that could introduce
  ERC-777-style reentrancy via `tokensReceived` / `tokensToSend`. If a hook
  token were ever whitelisted, every "transfer then update state" sequence
  becomes a reentrancy surface.
- **No fee-on-transfer / rebasing-balance tokens** (other than the explicitly
  handled stETH path). Code assumes `balanceAfter - balanceBefore == amount`
  sent. Flag any place that trusts the *input amount* instead of measuring the
  *actual received balance* when a fee-on-transfer token could be in play.
- **eETH is share-based and rebasing by design** — that is intentional and
  internal. The concern is *external* tokens flowing through Liquifier /
  restaking / rewards routers.

When reviewing: for each `IERC20` interaction, ask "what if this token takes a
fee, rebases, or calls back into us?" If the contract would mis-account, note
it — but scope severity to the realistic set of whitelisted tokens.

---

## 2. Truncation / overflow / underflow

Solidity 0.8 reverts on overflow, so the real risks are **silent truncation**,
**unchecked blocks**, and **precision loss**:

- **Downcasts.** Every `SafeCast`/explicit cast to `uint64`/`uint128`/`uint224`
  is a truncation candidate. Check share-rate checkpoints
  (`Checkpoints.Trace224`), rate-limiter bucket units, and gwei conversions
  (`amount / 1 gwei`) — sub-unit dust truncates to zero and may bypass
  rate-limit accounting.
- **`unchecked` blocks.** Any explicit `unchecked { ... }` (e.g. cross-multiplied
  share-rate comparisons `P1 * S0 < P0 * S1`) can overflow silently. Confirm
  operands are bounded.
- **Division before multiplication / rounding direction.** Confirm rounding
  always favors the protocol. The redemption fee path, the triple-guard
  (`amount ≤ shareOfEEth·rate/1e18`, worse-of-rate burn), and
  `sharesForAmount` / `amountForShare` are the hot spots. A consistent
  round-against-protocol mismatch that compounds is worth flagging.
- **Accounting deltas.** The `withdraw(_amountOfEEth)` path debits
  `totalValueOutOfLp` by the eETH credited at fulfill time, not the ETH paid.
  Verify the checked subtraction cannot underflow under a negative rebase
  (threshold is `_amountOfEEth`, not `_amount`).

For each arithmetic site, ask: *can an attacker steer inputs so truncation/
rounding accrues to them?* and *is the loss bounded by dust or unbounded?*

---

## 3. Inflation attacks (first-deposit and ongoing)

Share-based pools are classic inflation-attack targets. Check both flavors:

- **First-deposit inflation.** When `totalShares == 0` or `totalPooledEther == 0`,
  can a first depositor mint 1 wei of shares then donate a large amount directly
  to the pool to inflate the share price, so later depositors get rounded down
  to zero shares (loss of funds)? Check `LiquidityPool` share-mint math,
  `sharesForAmount` zero-handling, and whether any minimum-share / dead-shares
  / virtual-offset protection exists. (Note: `minAmountForShare` was **removed**
  in PR #451 — confirm no remaining code assumes that floor still protects
  against first-deposit inflation, and that an alternate defense exists.)
- **Donation / general inflation.** Can anyone force-feed ETH/tokens into a
  contract (`receive()`, `selfdestruct`, direct transfer) to move the share rate
  outside the path that the oracle/rebase caps police? The positive-rebase hard
  cap (`MAX_POSITIVE_REBASE_BPS`) only guards `rebase()` — verify no *other*
  path lets balance-derived accounting jump. Check `WeETH` wrap/unwrap backing
  invariant (`weETH.totalSupply ≤ eETH.shares(proxy)`) against donation.
- **weETH wrap value-neutrality.** Wrap/unwrap uses a transient flag to skip the
  global bucket. Confirm wrap↔unwrap is truly value-neutral and cannot be used
  to mint unbacked weETH or dodge limits.

Only rate these High if the inflation actually yields ≥10% theft or bricks
deposits/withdrawals.

---

## 4. Access control & role surface

The upgrade moves all auth onto `RoleRegistry` via `RolesLibrary`. Failure modes:

- **Modifier→role mapping drift.** Confirm each function's modifier resolves to
  the *intended* role (cross-check against the role table). A function that
  should be `onlyOperatingMultisig` but resolves to a weaker role is a real bug.
- **`DEPRECATED_*` storage placeholders.** These exist to preserve UUPS storage
  layout. Verify no live code path still reads/writes them as authority, and
  that slot positions did not shift across the upgrade.
- **Permissionless-by-design functions** (`executeTasks`, `claimWithdraw`,
  `finalizeWithdrawalsWhenStale`). These are *intentionally* open — the
  protection must live entirely in their internal validation (oracle consensus,
  finalization checks, balance walks). Probe those guards hard, since there is
  no role backstop.
- **Instant-revoke / kill switches.** `RevokeAdmin.revokeFast` must not be able
  to touch the 3 governance roles. The AVS slashing kill switch must be
  enforced on **both** `forwardOperatorCall` and `adminForwardCall` (admin
  cannot bypass).
- **Forwarding calls** (`forwardExternalCall`, `forwardEigenPodCall`). These
  execute arbitrary calls; confirm selector/target allowlisting cannot be
  bypassed (selector collisions, calldata not validated) and that reentrancy is
  contained.

---

## 5. Upgradeability & storage layout

UUPS proxies everywhere; `_authorizeUpgrade` should be `onlyUpgradeTimelock` only.

- **Slot collisions across the refactor.** The migration swapped OZ `Pausable` →
  custom `Pausable` (+ `DeprecatedOZPausable` placeholder) and OZ
  `ReentrancyGuard` → Solady transient (+ `DeprecatedOZReentrancyGuard` 50-slot
  placeholder). Verify placeholders sit in the **same inheritance position** and
  occupy the **same slot count** as what they replace, so existing proxies don't
  shift state.
- **Re-init safety.** `initialize*` / `initializeOnUpgrade*` functions must be
  one-shot (initializer-gated) and not re-callable. Inline-assembly slot writes
  during migration must be idempotent.
- **`__gap` correctness.** Check gap arrays were reduced to account for new
  variables; a wrong gap size silently corrupts the next contract's state on the
  next upgrade.

---

## 6. EIP-1153 transient storage dependency

PR #457 moved reentrancy guards (and the weETH wrap flag) to **transient
storage**. This introduces a hard chain-level dependency:

- **Confirm every chain in the deployment matrix has EIP-1153 live.** On a chain
  without it, `tstore`/`tload` break — the guard silently fails to protect, or
  the contract reverts. This is a deployment-matrix check, not a code check.
- **Transient slot collisions.** Confirm the wrap-context transient slot and the
  reentrancy-guard transient slot cannot collide with each other or any future
  transient flag.

---

## 7. Pause / blacklist / rate-limit (layered controls)

The defense model is intentionally aggressive and layered. Failure modes:

- **Bypass paths.** For each restriction (legacy pause, `PausableUntil`,
  blacklist, global rate-limit, per-address rate-limit), enumerate which
  functions enforce it and find the ones that *don't*. A fund-flow function
  missing a guard its siblings have is the pattern to hunt (e.g. confirm
  `undelegate()` is gated like `queueWithdrawals`).
- **Griefing / self-DoS.** Per-pauser cooldown (7d) and duration fallback exist
  to stop pause-griefing and silent no-op pauses. Confirm an unconfigured
  duration (0) falls back to `MIN_PAUSE_DURATION` rather than burning the
  cooldown on a no-op.
- **Rate-limit math.** Bucket consume rounds up, init rounds down — confirm the
  asymmetry can't be exploited to drain capacity with dust, and that
  `consumeForAddressIfConfigured` ships dark (no-op until configured) safely.
- **Blacklist coverage.** `nonBlacklisted` should cover both caller and
  beneficiary where relevant (e.g. deposit-to-recipient). Note finalized
  `claimWithdraw` is intentionally **not** pausable — that is by design (users
  must always exit), so do not flag it as a missing guard.

---

## 8. Oracle / rebase / withdrawal-finalization

The exchange rate is the protocol's crown jewel. Concerns:

- **Rebase caps as the only envelope.** There is no second-opinion oracle
  (deferred). The APR cap, asymmetric negative cap (`maxNegativeRebaseBps`),
  per-report delta cap (`SINGLE_REPORT_REBASE_DELTA_CAP_BPS`), and positive hard
  cap (`MAX_POSITIVE_REBASE_BPS`) are the entire defense. Confirm a single
  malicious/buggy report cannot move the rate beyond these, and that long
  `elapsedTime` reports are bounded by the absolute delta cap.
- **Frozen-rate withdrawals.** Finalization snapshots a share rate; the
  `min/maxAcceptableShareRate` clamp was **removed** in PR #451. Verify safety
  now genuinely rests on the LP `withdraw(_amountOfEEth)` accounting fix + the
  triple-guard (G1/G2/G3), and that a legacy (pre-upgrade) tokenId can't resolve
  to a wrong rate during the freeze rollout (finalize-ordering sentinel).
- **Quorum.** Confirm the strict-majority check
  (`quorumSize < minQuorumSize || numActive < quorumSize || numActive >= 2*quorumSize`)
  cannot be satisfied by a minority.
- **Stale fallback.** `finalizeWithdrawalsWhenStale` is permissionless and walks
  requests vs LP balance — confirm it cannot over-finalize beyond available ETH.

---

## 9. External-protocol integration (EigenLayer, Lido, Chainlink)

- **Lido withdrawal queue** min/max limits are read at runtime; request-splitting
  must not produce a sub-minimum chunk. No replay protection on request IDs —
  confirm root/ID tracking can't desync if a batch partially fails.
- **EigenLayer** share↔underlying conversions assume linearity; slashing makes
  them non-linear. There is no on-chain slashing-sync — confirm stale staked
  views can't be exploited, and that queued/completed withdrawal root sets stay
  consistent with EigenLayer state across partial failures.
- **Chainlink** price validation (Liquifier) must enforce staleness window and
  max deviation; confirm a stale/zero/negative answer reverts rather than mints
  at a bad rate.

---

## 10. Reentrancy & call ordering

- **CEI compliance.** With guards now transient, double-check that
  state-mutating external calls (ETH sends to pods/LP/recipients, token
  transfers) still follow checks-effects-interactions even where a `nonReentrant`
  guard is *absent* (e.g. contracts that dropped their guard — `EtherFiRestaker`,
  `StakingManager`).
- **Cross-contract reentrancy.** A guard on one contract does not protect a
  second contract reached via an external call. Trace whether a withdrawal/claim
  can reenter a *different* in-scope contract and observe half-updated state.
- **Gas-stipend sends.** Fixed-stipend ETH transfers can fail silently if the
  recipient's `receive()` grows; confirm failures revert or are handled, not
  swallowed.

---

## 11. Cross-repo scope (do not skip)

Two changes live in adjacent repos but are in audit scope:

- **`avs-smart-contracts` — slashing-registration kill switch.** One-way disable;
  must be enforced on both forwarding entrypoints; calldata-too-short must revert
  defensively; AVS-address offset in the watch-list must be correct.
- **`weETH-cross-chain` — L1 sync pool pause.** `whenNotPaused` must wrap both
  LayerZero deposit hooks (`_anticipatedDeposit` / `_finalizeDeposit`); tighter
  bounds (`MAX_PAUSE_DURATION = 3d`, `PAUSER_UNTIL_COOLDOWN = 1d`) must be
  enforced.

---

## 12. "Cosmetic-only" claims to verify (PR #451 §5.4)

A broad NatSpec / method-reordering pass claims **no logic change**. Treat that
as a claim to **disprove**: diff the listed contracts and confirm reordering
didn't change modifier order, visibility, initialization order, or introduce a
behavioral delta. NatSpec that contradicts code behavior is itself a finding.

---

## Review workflow summary

1. Start from the in-scope contract list; ignore `src/archive/*` and unchanged contracts.
2. For each contract, walk §1–§12 categories and record hypotheses.
3. For each hypothesis, find the concrete code path and construct a realistic exploit/PoC sketch.
4. Triage with the §0 rubric — **High only for ≥10% fund loss or full DoS.**
5. Separate confirmed bugs from defense-in-depth observations; don't conflate.
