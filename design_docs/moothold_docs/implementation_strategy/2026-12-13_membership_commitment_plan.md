# Signed evidence on Moot membership changes

**Status:** 2026-12-13: landed. Gemot owns the membership operation;
Isocosm owns the draft frontier it commits to.

## Decisions

### membership_commitment D1 (new, 2026-12-13)

May Gemot bind a digest in the signed change itself?

> Yes. Add an optional purpose-tagged digest to signed removals and write-losing demotions. Isocosm verifies its exact draft list against it. Preserve existing group records.

Links: area Membership · governs crates/gemot/src/moot/group · summary Bind application evidence to the single signed loss of authority.

## Phases

1. **Sign and carry.** Keep the three-field membership body and add an
   optional commitment to the signed header extensions. Done when both
   signing routes and native drops carry it, old records remain byte-identical,
   and changing the tag or digest cannot reuse a signature.
2. **Enforce scope.** Permit a removal or a change from Write or Manage to
   Read or Pull. Done when a peer checks the old role at the signed
   dependencies after out-of-order delivery and rejects an ineligible
   commitment. Ordinary changes still work without evidence.

## Application contract

Use `author_for_identity_with_commitment` or `author_seed_with_commitment`
with a nonblank protocol/version purpose and a 32-byte digest. The group
log carries only those two fields, never the application contents. A
consumer must verify that the change belongs to its accepted membership
history via `MootGroup::accepts_evidence` and matches the group and member
in question. Check the exact
purpose and recompute the committed digest over the application evidence.
An absent commitment establishes no exception for a former writer.
A retained, pending or rejected operation alone cannot establish one either.

## Findings

- 2026-12-13: `crates/gemot/src/moot/group/wire.rs` signs the address and
  payload hash together. Omitting the absent field preserves the original
  extension encoding. The header caches the original signed CBOR separately
  from its public typed fields. The policy in `group/store.rs` checks them
  against one another before storing an operation.
- 2026-12-13: `group/store.rs` materializes a dependency graph. The old role
  must be read at the author's frontier, since a concurrent promotion can
  otherwise make an unrelated Read-to-Pull change look like a loss of Write.

## Progress

- 2026-12-13: Added optional membership evidence, checked signing and
  materialization paths and compatibility controls in `group/store/tests.rs`.
- 2026-12-13: Excluded pending, rejected and concurrently suppressed
  changes from evidence lookup. Checked both arrival orders in the store.
