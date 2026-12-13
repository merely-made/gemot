// Copyright 2026 Mark Alan Boykin
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
// SPDX-License-Identifier: MPL-2.0

//! Historical membership reads over the materialized authorization graph.
//!
//! Consumers must still check later losses of authority. An old membership
//! view alone does not let a writer backdate an operation after revocation.

use super::{MootGroup, MootGroupCrdt, MootGroupOperationId, MootMember};
use std::collections::BTreeSet;

impl MootGroup {
    /// A signed change admitted by this fold and not suppressed by a
    /// concurrent manager removal. This includes records with no application
    /// commitment: a plain loss of write access still ends a grant.
    pub fn accepts_change(&self, hash: &[u8; 32]) -> bool {
        let id = MootGroupOperationId(*hash);
        self.state.inner.operations.contains_key(&id) && !self.state.inner.ignore.contains(&id)
    }

    /// Resolve roles at an exact, nonempty frontier of this group's accepted
    /// history. Missing, duplicate or causally redundant heads are invalid.
    pub fn members_at_heads(&self, heads: &[[u8; 32]]) -> Option<Vec<MootMember>> {
        self.history_at(heads)?;
        let heads = heads.iter().copied().map(MootGroupOperationId).collect();
        let members = MootGroupCrdt::members_at(&self.state, heads, self.group).ok()?;
        let mut snapshot: Vec<_> = members
            .into_iter()
            .map(|(id, access)| MootMember {
                member: id.0,
                access: (&access.level).into(),
            })
            .collect();
        snapshot.sort_unstable_by_key(|entry| entry.member);
        Some(snapshot)
    }

    /// Whether the given change is a head or an ancestor of this frontier.
    /// This tests causality, not whether the change's effects survived
    /// concurrent changes. Check `accepts_change` separately for that.
    pub fn includes_at_heads(&self, heads: &[[u8; 32]], hash: &[u8; 32]) -> bool {
        self.history_at(heads)
            .is_some_and(|history| history.contains(&MootGroupOperationId(*hash)))
    }

    fn history_at(&self, heads: &[[u8; 32]]) -> Option<BTreeSet<MootGroupOperationId>> {
        let operations = &self.state.inner.operations;
        if heads.is_empty() || heads.len() > operations.len() {
            return None;
        }
        let frontier: BTreeSet<_> = heads.iter().copied().map(MootGroupOperationId).collect();
        if frontier.len() != heads.len() {
            return None;
        }
        let mut history = BTreeSet::new();
        let mut pending: Vec<_> = frontier.iter().copied().collect();
        while let Some(id) = pending.pop() {
            if !history.insert(id) {
                continue;
            }
            for parent in &operations.get(&id)?.dependencies {
                if frontier.contains(parent) {
                    return None;
                }
                pending.push(*parent);
            }
        }
        Some(history)
    }
}

#[cfg(test)]
mod tests {
    use super::super::store::MootGroupStore;
    use super::super::{MootAccessLevel::*, MootMember, MootMembershipAction::*};
    use p2panda_core::SigningKey;

    #[tokio::test]
    async fn a_regrant_does_not_rewrite_the_history_visible_at_a_draft() {
        let seed = [9; 32];
        let manager = *SigningKey::from_bytes(&seed).verifying_key().as_bytes();
        let member = [7; 32];
        let store = MootGroupStore::in_memory([1; 32]);
        let created = store
            .author_seed(
                seed,
                Create {
                    initial_members: vec![
                        MootMember {
                            member: manager,
                            access: Manage,
                        },
                        MootMember {
                            member,
                            access: Write,
                        },
                    ],
                },
            )
            .await
            .unwrap();
        let prior = *created.hash.as_bytes();
        let removed = store.author_seed(seed, Remove { member }).await.unwrap();
        let cut = *removed.hash.as_bytes();
        let granted = store
            .author_seed(
                seed,
                Add {
                    member,
                    access: Write,
                },
            )
            .await
            .unwrap();
        let after = *granted.hash.as_bytes();
        let group = store.group().await.unwrap();
        assert!(group.accepts_change(&cut));
        assert!(!group.accepts_evidence(&cut));
        assert!(!group.accepts_change(&[0; 32]));
        assert_eq!(
            group.members_at_heads(&[prior]).unwrap(),
            group.member_snapshots()
        );
        assert_eq!(
            group.members_at_heads(&[cut]).unwrap(),
            vec![MootMember {
                member: manager,
                access: Manage
            }]
        );
        assert!(group.includes_at_heads(&[after], &prior));
        assert!(group.includes_at_heads(&[after], &cut));
        assert!(group.includes_at_heads(&[cut], &cut));
        assert!(!group.includes_at_heads(&[prior], &cut));
        for bad in [
            vec![],
            vec![prior, prior],
            vec![prior, after],
            vec![[0; 32]],
            vec![after, [0; 32]],
        ] {
            assert!(group.members_at_heads(&bad).is_none());
            assert!(!group.includes_at_heads(&bad, &prior));
        }
    }

    #[tokio::test]
    async fn concurrent_heads_combine_but_neither_includes_its_sibling() {
        let manager = |seed| MootMember {
            member: *SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
            access: Manage,
        };
        let a = MootGroupStore::in_memory([8; 32]);
        let b = MootGroupStore::in_memory([8; 32]);
        let init = a
            .author_seed(
                [1; 32],
                Create {
                    initial_members: vec![manager([1; 32]), manager([2; 32])],
                },
            )
            .await
            .unwrap();
        b.accept(&init).await.unwrap();
        let left = a
            .author_seed(
                [1; 32],
                Add {
                    member: [3; 32],
                    access: Read,
                },
            )
            .await
            .unwrap();
        let right = b
            .author_seed(
                [2; 32],
                Add {
                    member: [4; 32],
                    access: Write,
                },
            )
            .await
            .unwrap();
        a.accept(&right).await.unwrap();
        let group = a.group().await.unwrap();
        let (l, r) = (*left.hash.as_bytes(), *right.hash.as_bytes());
        assert!(!group.includes_at_heads(&[l], &r));
        assert!(group.includes_at_heads(&[r, l], init.hash.as_bytes()));
        assert_eq!(
            group.members_at_heads(&[l, r]).unwrap(),
            group.member_snapshots()
        );
        let left_only = group.members_at_heads(&[l]).unwrap();
        assert!(left_only.iter().any(|entry| entry.member == [3; 32]));
        assert!(left_only.iter().all(|entry| entry.member != [4; 32]));
    }
}
