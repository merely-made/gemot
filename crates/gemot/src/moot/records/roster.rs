use std::collections::BTreeMap;

use mooting::{ElectorateSnapshot, RecognitionContext, RecognitionPolicy};
use p2panda_core::{Hash, Operation};
use serde::{Deserialize, Serialize};

use servitor::{AuthorityProvider, Cap, Mode, Subject};

use super::collection::CollectionFact;
use super::retention::MootRosterSnapshot;
use super::wire::{MootEvent, MootExt, attributed, from_operation, verify};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Declaration {
    pub name: String,
    pub charter: String,
    pub by: [u8; 32],
    pub at_ms: u64,
    pub op_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub name: String,
    pub joined_at_ms: u64,
    pub join_op_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaunaEntry {
    pub manifest_id: [u8; 32],
    pub schema_id: String,
    pub title: String,
    pub shared_by: [u8; 32],
    pub at_ms: u64,
    pub op_hash: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaunaWithdrawal {
    pub target_share: [u8; 32],
    pub withdrawn_by: [u8; 32],
    pub at_ms: u64,
    pub op_hash: [u8; 32],
}

pub fn fauna_cap() -> Cap {
    Cap::scope("moot/fauna").expect("a valid scope")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MootRoster {
    pub declaration: Option<Declaration>,
    pub members: BTreeMap<[u8; 32], Member>,
    pub membership_revision: [u8; 32],
    pub fauna: Vec<FaunaEntry>,
    #[serde(default)]
    pub withdrawals: Vec<FaunaWithdrawal>,
    #[serde(default)]
    pub collections: Vec<CollectionFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflow: Vec<super::super::workflow::WorkflowFact>,
}

impl MootRoster {
    pub fn electorate_snapshot(&self, moot_id: [u8; 32]) -> ElectorateSnapshot {
        ElectorateSnapshot::new(
            moot_id,
            self.membership_revision,
            self.members.keys().copied(),
        )
    }

    pub fn recognition_context(
        &self,
        moot_id: [u8; 32],
        policy: RecognitionPolicy,
    ) -> RecognitionContext {
        RecognitionContext::new(policy, self.electorate_snapshot(moot_id))
    }

    pub fn authorized_fauna(&self, authority: &impl AuthorityProvider) -> Vec<&FaunaEntry> {
        let cap = fauna_cap();
        self.fauna
            .iter()
            .filter(|entry| {
                authority.covers(Subject::new(entry.shared_by), &cap, Mode::Write)
                    && !self.withdrawals.iter().any(|withdrawal| {
                        withdrawal.target_share == entry.op_hash
                            && withdrawal.withdrawn_by == entry.shared_by
                    })
            })
            .collect()
    }

    pub fn fold<'a, I>(moot_id: [u8; 32], ops: I) -> Self
    where
        I: IntoIterator<Item = &'a Operation<MootExt>>,
    {
        Self::fold_from_snapshot(moot_id, &MootRosterSnapshot::default(), ops)
    }

    pub fn fold_from_snapshot<'a, I>(
        moot_id: [u8; 32],
        snapshot: &MootRosterSnapshot,
        ops: I,
    ) -> Self
    where
        I: IntoIterator<Item = &'a Operation<MootExt>>,
    {
        Self::fold_records(moot_id, snapshot, ops, None)
    }

    pub(super) fn fold_records<'a>(
        moot_id: [u8; 32],
        snapshot: &MootRosterSnapshot,
        ops: impl IntoIterator<Item = &'a Operation<MootExt>>,
        writers: Option<&super::super::directory::PlaceWriters>,
    ) -> Self {
        let mut declarations: BTreeMap<[u8; 32], Declaration> = BTreeMap::new();
        let mut joins: BTreeMap<[u8; 32], (u64, [u8; 32], String)> = BTreeMap::new();
        let mut fauna: Vec<FaunaEntry> = Vec::new();
        let mut withdrawals: BTreeMap<[u8; 32], FaunaWithdrawal> = BTreeMap::new();
        let mut collections: BTreeMap<[u8; 32], CollectionFact> = BTreeMap::new();
        let mut workflow = BTreeMap::new();
        for fact in &snapshot.roster.workflow {
            if fact.verified_for(moot_id) {
                workflow.insert(fact.op_hash, fact.clone());
            }
        }

        if let Some(declaration) = &snapshot.roster.declaration {
            declarations.insert(declaration.op_hash, declaration.clone());
        }
        for (author, member) in &snapshot.roster.members {
            joins.insert(
                *author,
                (
                    member.joined_at_ms,
                    member.join_op_hash,
                    member.name.clone(),
                ),
            );
        }
        fauna.extend(snapshot.roster.fauna.iter().cloned());
        for withdrawal in &snapshot.roster.withdrawals {
            withdrawals.insert(withdrawal.op_hash, withdrawal.clone());
        }
        for fact in &snapshot.roster.collections {
            collections.insert(fact.op_hash, fact.clone());
        }

        for op in ops {
            if !verify(op) {
                continue;
            }
            let Ok((id, event)) = from_operation(op) else {
                continue;
            };
            if id != moot_id {
                continue;
            }
            let proof = op.header.extensions.persona.and_then(|named| {
                writers?.proof(named, *op.header.verifying_key.as_bytes())
            });
            let Ok(author) = attributed(op, proof) else {
                continue;
            };
            let op_hash = *op.hash.as_bytes();
            match event {
                MootEvent::Declared {
                    name,
                    charter,
                    at_ms,
                } => {
                    declarations.insert(
                        op_hash,
                        Declaration {
                            name,
                            charter,
                            by: author,
                            at_ms,
                            op_hash,
                        },
                    );
                }
                MootEvent::Joined { name, at_ms } => {
                    let candidate = (at_ms, op_hash, name);
                    joins
                        .entry(author)
                        .and_modify(|existing| {
                            if (candidate.0, candidate.1) < (existing.0, existing.1) {
                                *existing = candidate.clone();
                            }
                        })
                        .or_insert(candidate);
                }
                MootEvent::Shared {
                    manifest_id,
                    schema_id,
                    title,
                    at_ms,
                } => {
                    fauna.push(FaunaEntry {
                        manifest_id,
                        schema_id,
                        title,
                        shared_by: author,
                        at_ms,
                        op_hash,
                    });
                }
                MootEvent::Withdrawn {
                    target_share,
                    at_ms,
                } => {
                    withdrawals.entry(op_hash).or_insert(FaunaWithdrawal {
                        target_share,
                        withdrawn_by: author,
                        at_ms,
                        op_hash,
                    });
                }
                MootEvent::Collection { event } => {
                    collections.entry(op_hash).or_insert(CollectionFact {
                        event,
                        by: author,
                        op_hash,
                    });
                }
                MootEvent::Workflow { .. } => {
                    if let Some(fact) = super::super::workflow::WorkflowFact::from_record(op, writers) {
                        workflow.insert(op_hash, fact);
                    }
                }
                MootEvent::RetentionCheckpoint { .. } | MootEvent::HistoryPruned { .. } => {}
            }
        }

        let declaration = declarations.into_iter().next().map(|(_, d)| d);
        let membership_revision = membership_revision(&joins);
        let members = joins
            .into_iter()
            .map(|(author, (joined_at_ms, join_op_hash, name))| {
                (
                    author,
                    Member {
                        name,
                        joined_at_ms,
                        join_op_hash,
                    },
                )
            })
            .collect();
        fauna.sort_by_key(|entry| (entry.at_ms, entry.op_hash));
        let mut withdrawals: Vec<_> = withdrawals.into_values().collect();
        withdrawals.sort_by_key(|withdrawal| {
            (
                withdrawal.target_share,
                withdrawal.at_ms,
                withdrawal.op_hash,
            )
        });
        let collections = collections.into_values().collect();

        Self {
            declaration,
            members,
            membership_revision,
            fauna,
            withdrawals,
            collections,
            workflow: workflow.into_values().collect(),
        }
    }
}

impl Default for MootRoster {
    fn default() -> Self {
        Self {
            declaration: None,
            members: BTreeMap::new(),
            membership_revision: membership_revision(&BTreeMap::new()),
            fauna: Vec::new(),
            withdrawals: Vec::new(),
            collections: Vec::new(),
            workflow: Vec::new(),
        }
    }
}

fn membership_revision(joins: &BTreeMap<[u8; 32], (u64, [u8; 32], String)>) -> [u8; 32] {
    let mut bytes = b"gemot/moot-membership/v1\0".to_vec();
    for (author, (_, operation, _)) in joins {
        bytes.extend_from_slice(author);
        bytes.extend_from_slice(operation);
    }
    *Hash::digest(bytes).as_bytes()
}

#[cfg(test)]
#[path = "roster/tests.rs"]
mod tests;
