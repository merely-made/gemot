# Signed evidence on Moot membership changes

**Status:** 2026-12-13: landed. Gemot owns the membership operation;
Isocosm owns the draft frontier it commits to.

## Decisions

### membership_commitment D1 (new, 2026-12-13)

May Gemot bind a digest in the signed change itself?

> Yes. Add an optional purpose-tagged digest to signed removals and write-losing demotions. Isocosm verifies its exact draft list against it. Preserve existing group records.

Links: area Membership · governs crates/gemot/src/moot/group · summary Bind application evidence to the single signed loss of authority.

### membership_commitment D2 (refines D1, 2026-12-13)

Which product should request the binary-scoped membership key?

> Keep signing in Gemot. Isocosm stages the draft lists, hands Gemot the digest and checks the returned membership change. Keep Isocosm grants unchanged.

Links: area Membership · amends membership_commitment D1 · summary Keep the membership signer on the Gemot side of the application handoff.

## Phases

1. **Sign and carry.** Keep the three-field membership body and add an
   optional commitment to the signed header extensions. Done when both
   signing routes and native drops carry it, old records remain byte-identical,
   and changing the tag or digest cannot reuse a signature.
2. **Enforce scope.** Permit a removal or a change from Write or Manage to
   Read or Pull. Done when a peer checks the old role at the signed
   dependencies after out-of-order delivery and rejects an ineligible
   commitment. Ordinary changes still work without evidence.

3. **Read the signed history.** Resolve a draft's membership frontier and
   check whether a later action descends from a particular cut. Done when
   missing, duplicate and redundant heads fail closed, concurrent branches
   remain distinct, and a regrant does not rewrite evidence of a prior loss.
4. **Review and sign in Gemot.** Return the normal membership operation,
   signed at the reviewed heads. Done when other groups, managers, stale
   requests and retries fail closed and the ordinary outbound lane carries
   the reviewed commitment without the draft list.

## Application contract

Use `author_for_identity_with_commitment` or `author_seed_with_commitment`
with a nonblank protocol/version purpose and a 32-byte digest. The group
log carries only those two fields, never the application contents. A
consumer must verify that the change belongs to its accepted membership
history via `MootGroup::accepts_evidence` and matches the group and member
in question. Check the exact purpose and recompute the committed digest over the application evidence.
An absent commitment establishes no exception for a former writer.
A retained, pending or rejected operation alone cannot establish one either.

Use `members_at_heads` for the roles at a signed draft frontier and
`includes_at_heads` for inclusive ancestry. Neither replaces current
authorization. A regrant can authorize new work but cannot legitimize
previously unacknowledged edits made on a pre-revocation branch.

### External application handoff

1. The application durably stages its private lists and sends an unsigned
   `group::wire::MembershipCommitmentRequest` (JSON for file interchange).
   It names the Moot, approving manager root, exact ordered auth heads,
   action including target and resulting access, and tagged digest.
2. The Gemot manager checks the target, action, purpose and digest against
   the originating application. Merely receiving a request never triggers
   signing. After review, the manager's host calls
   `Moot::approve_membership_commitment` (or the group's
   `approve_commitment`). A stale request needs fresh review. The response
   is the ordinary signed membership operation via `Moot::outbound` or
   the membership store's native drop. No new grant flows to the application.
3. The application imports the signed change and checks the accepted signer,
   group, observed heads, action, purpose and digest against the staged data.
   On interrupted delivery recover from the signed change and staged lists;
   neither an unsigned request nor a local journal entry conveys authority.

## Findings

- 2026-12-13: `crates/gemot/src/moot/group/wire.rs` signs the address and
  payload hash together. Omitting the absent field preserves the original
  extension encoding. The header caches the original signed CBOR separately
  from its public typed fields. The policy in `group/store.rs` checks them
  against one another before storing an operation.
- 2026-12-13: `group/store.rs` materializes a dependency graph. The old role
  must be read at the author's frontier, since a concurrent promotion can
  otherwise make an unrelated Read-to-Pull change look like a loss of Write.

- 2026-12-13: `membership_identity_salt` in `group/wire.rs` ends in a raw
  32-byte group ID. Armillary's `SaltPattern::Exact` takes text. A prefix
  declaration would cover other groups, which D2 does not authorize.

## Progress

- 2026-12-13: Added optional membership evidence, checked signing and
  materialization paths and compatibility controls in `group/store/tests.rs`.
- 2026-12-13: Excluded pending, rejected and concurrently suppressed
  changes from evidence lookup. Checked both arrival orders in the store.
- 2026-12-13: Added historical membership and inclusive ancestry queries in
  `group/history.rs`, plus the reviewed group and aggregate approval paths
  in `group/store.rs` and `service/records.rs`. Isocosm owns the list checks.
- 2026-12-13: `accepts_change` distinguishes a plain effective revocation
  from an ignored operation. It ends the earlier writing grant even when the
  record has no commitment. Only `accepts_evidence` can attest a retained
  draft list. Regranting access does not supply missing evidence.
