# Race Conditions and Business Logic Testing

Logic flaws and timing windows are usually missed by scanners. Focus on invariant violations that are provable without harming real users or data.

## Map the business rules

- [ ] Enumerate rules the system claims to enforce: balance limits, coupon reuse, one-per-user, approval steps, refund windows.
- [ ] Identify state transitions and where the server commits them (database write, queue message, payment call).
- [ ] Look for check-then-act sequences: validate, wait, then write.
- [ ] Note client-side-only enforcement such as disabled buttons, hidden fields or local validation.

## Concurrency probes

- [ ] Send identical state-changing requests in parallel with a short repeat count.
- [ ] Test coupon redemption, gift-card top-up, withdrawal, voting and like counters.
- [ ] Test resource creation that must be unique per user (username, referral, booking slot).
- [ ] Test balance transfers and refunds for double-spend windows.
- [ ] Repeat each test in a controlled account; never target real customer balances.

```bash
# Fire N identical requests at once against a maintenance test account.
seq 1 20 | xargs -P 20 -I{} curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "https://target.example/api/coupon/redeem" \
  -H 'Authorization: Bearer TEST_TOKEN' -d 'code=WELCOME10'
```

## Invariant and workflow bypass

- [ ] Skip workflow steps by calling later-stage endpoints directly.
- [ ] Change quantity or price after validation and before checkout.
- [ ] Reuse a signed request, idempotency key or payment token.
- [ ] Test negative quantities, zero amounts, overflow values and rounding edge cases.
- [ ] Test currency confusion, unit confusion and floating-point rounding on invoices.
- [ ] Check refund and cancellation windows enforced by client clocks.

## Authorization edge cases

- [ ] Horizontal access: swap object ids between two test identities.
- [ ] Vertical access: call admin endpoints with a normal account.
- [ ] Role changes mid-session: does a demoted user retain old capabilities?
- [ ] Invitation, transfer-of-ownership and team-membership flows.

## Evidence and safety

- [ ] Prove the over-claim without keeping the benefit: refund the coupon, cancel the order, reset the balance.
- [ ] Record timestamps to the millisecond, request concurrency and server responses.
- [ ] Distinguish a race window from a simple missing validation; both are reportable but differently.
- [ ] Do not run destructive high-volume floods; respect rate limits and resource policies.

## Reporting

- [ ] State the violated invariant, reproduction rate (for example, 3 of 20 parallel requests succeeded) and impact.
- [ ] Recommend transactional guarantees, row locking, idempotency keys and server-side state machines.
- [ ] Include a remediation retest that repeats the concurrency probe.
