// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

use super::*;

const MOOT: [u8; 32] = [9; 32];

fn version_grant() -> CapabilityGrant {
    CapabilityGrant {
        id: [7; 32],
        subject: [3; 32],
        path_prefix: "moot/example/kept/version/capture/read".into(),
        not_before_ms: 2,
        expires_at_ms: Some(40),
        delegation_depth: 0,
    }
}

async fn founded() -> (
    ConstitutionStore<MemoryBackend>,
    Ed25519Keypair,
    Constitution,
) {
    let key = Ed25519Keypair::from_seed([1; 32]);
    let founder = WriterKey::public_key(&key);
    let store = ConstitutionStore::in_memory(MOOT, founder);
    store
        .author_genesis_as(
            &key,
            None,
            None,
            ConstitutionRules::founder_only(founder),
            1,
        )
        .await
        .unwrap();
    let state = store.constitution().await.unwrap().unwrap();
    (store, key, state)
}

#[tokio::test]
async fn stale_issuance_does_not_replace_competing_constitution_clauses() {
    let (store, founder, first) = founded().await;
    let mut competing = first.rules.clone();
    competing.checkpoint_signers.insert([2; 32]);
    store
        .author_amendment_as(&founder, competing.clone(), 3)
        .await
        .unwrap();
    let latest = store.constitution().await.unwrap().unwrap();

    assert!(matches!(
        store
            .issue_grant_as(&founder, &first.revision, version_grant(), 4)
            .await,
        Err(ConstitutionStoreError::Constitution(
            ConstitutionError::StaleRevision
        ))
    ));
    assert_eq!(store.constitution().await.unwrap().unwrap(), latest);
    store
        .issue_grant_as(&founder, &latest.revision, version_grant(), 4)
        .await
        .unwrap();
    competing.grant(version_grant());
    let issued = store.constitution().await.unwrap().unwrap();
    assert_eq!(issued.rules, competing);

    let mut conflicting = version_grant();
    conflicting.subject = [8; 32];
    assert!(matches!(
        store
            .issue_grant_as(&founder, &issued.revision, conflicting, 5)
            .await,
        Err(ConstitutionStoreError::GrantIdConflict)
    ));
    assert_eq!(store.constitution().await.unwrap().unwrap(), issued);
}

struct CompetingSigner {
    founder: Ed25519Keypair,
    store: ConstitutionStore<MemoryBackend>,
    rules: ConstitutionRules,
}

impl WriterKey for CompetingSigner {
    fn public_key(&self) -> [u8; 32] {
        WriterKey::public_key(&self.founder)
    }

    fn sign(&self, bytes: &[u8]) -> Result<[u8; 64], SigningRefusal> {
        // Simulate waiting on a key provider while another writer advances the
        // live fold. The rival's signer is local and does not call this hook.
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap()
                        .block_on(self.store.author_amendment_as(
                            &self.founder,
                            self.rules.clone(),
                            3,
                        ))
                        .unwrap();
                })
                .join()
                .unwrap();
        });
        WriterKey::sign(&self.founder, bytes)
    }
}

#[tokio::test]
async fn competing_amendment_while_signing_cannot_be_overwritten() {
    let (store, founder, first) = founded().await;
    let mut rules = first.rules.clone();
    rules.checkpoint_signers.insert([6; 32]);
    let signer = CompetingSigner {
        founder,
        store: store.clone(),
        rules: rules.clone(),
    };

    assert!(matches!(
        store
            .issue_grant_as(&signer, &first.revision, version_grant(), 4)
            .await,
        Err(ConstitutionStoreError::Constitution(
            ConstitutionError::StaleRevision
        ))
    ));
    assert_eq!(store.constitution().await.unwrap().unwrap().rules, rules);
    assert_eq!(store.operations().await.unwrap().len(), 2);
}

#[tokio::test]
async fn exact_withdrawal_preserves_other_people_and_paths() {
    let (store, founder, first) = founded().await;
    let grant = version_grant();
    let mut rules = first.rules.clone();
    rules.grant(grant.clone());
    rules.grant(CapabilityGrant {
        id: [10; 32],
        ..grant.clone()
    });
    let other = CapabilityGrant {
        id: [11; 32],
        subject: [12; 32],
        ..grant.clone()
    };
    let ancestor = CapabilityGrant {
        id: [13; 32],
        path_prefix: "moot/example/kept".into(),
        ..grant.clone()
    };
    rules.grant(other.clone());
    rules.grant(ancestor.clone());
    store.author_amendment_as(&founder, rules, 3).await.unwrap();
    let reviewed = store.constitution().await.unwrap().unwrap();

    assert!(matches!(
        store
            .withdraw_grants_as(
                &founder,
                &first.revision,
                grant.subject,
                &grant.path_prefix,
                4
            )
            .await,
        Err(ConstitutionStoreError::Constitution(
            ConstitutionError::StaleRevision
        ))
    ));
    store
        .withdraw_grants_as(
            &founder,
            &reviewed.revision,
            grant.subject,
            &grant.path_prefix,
            4,
        )
        .await
        .unwrap();
    let accepted = store.constitution().await.unwrap().unwrap();
    assert_eq!(
        accepted.rules.capability_grants,
        BTreeMap::from([(other.id, other), (ancestor.id, ancestor)])
    );
}
