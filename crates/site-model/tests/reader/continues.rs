use gemot::moot::LogHandoff;
use gemot_site::publication::reader::history::{ReaderHistory, ReaderHistoryError};
use stickleback::edition::{
    ContentRef, EditionBody, EditionChain, EditionId, EditionKind, EditionLimits, EditionWriter,
    Provenance, SigningKey, verify_edition_chain,
};

use super::*;

const MOVED: CollectionId = CollectionId([74; 32]);

fn log(key: &SigningKey, count: usize) -> EditionChain {
    let mut writer = EditionWriter::new(key.clone());
    let operations: Vec<_> = (0..count)
        .map(|at| {
            let digest = PublishedSnapshotV1::decode(FIXTURES[at])
                .unwrap()
                .digest()
                .unwrap();
            writer
                .append(&EditionBody {
                    kind: EditionKind::Site,
                    content: ContentRef::Snapshot {
                        digest: EditionId(digest),
                    },
                    provenance: Provenance {
                        source: "test".into(),
                        created_ms: 1,
                    },
                    fork_of: None,
                    hints: vec![],
                    sealed: None,
                })
                .unwrap()
        })
        .collect();
    verify_edition_chain(
        key.verifying_key().as_bytes(),
        &operations,
        EditionLimits::default(),
    )
    .unwrap()
}

#[test]
fn a_site_moved_from_its_log_to_a_moot_keeps_its_lineage() {
    pollster::block_on(async {
        let mut a = Author::new().await;
        let key = SigningKey::from_bytes(&[9; 32]);
        let chain = log(&key, 2);
        a.trust.collection.collection_id = MOVED;
        let handoff = LogHandoff::sign(&key, a.trust.collection, 1, chain.head().id.0);

        let mut unsigned = handoff.clone();
        unsigned.seq_num = 0;
        assert!(
            a.moot
                .declare_continued_collection_for_identity(
                    &a.identity,
                    MOVED,
                    "Garden".into(),
                    unsigned,
                    3,
                )
                .await
                .is_err()
        );
        a.moot
            .declare_continued_collection_for_identity(
                &a.identity,
                MOVED,
                "Garden".into(),
                handoff.clone(),
                3,
            )
            .await
            .unwrap();
        let version = a
            .moot
            .authorized_collection(MOVED, 10)
            .await
            .unwrap()
            .unwrap()
            .version;
        publication::publish_public_snapshot(
            &a.moot,
            &a.identity,
            &mut a.content,
            &PublishedSnapshotV1::decode(FIXTURES[2]).unwrap(),
            &version,
            None,
            "Garden".into(),
            10,
        )
        .await
        .unwrap();

        let opened = verify(&a.trust, &a.export().await, FIXTURES[2])
            .await
            .unwrap();
        assert_eq!(opened.continues, Some(handoff));
        assert_eq!(opened.resolve_log(&chain).unwrap().id, chain.head().id);
        let refused = |log: &EditionChain| opened.resolve_log(log).unwrap_err().to_string();
        assert!(refused(&log(&key, 3)).contains("past its hand-off"));
        assert!(refused(&log(&key, 1)).contains("does not hold"));
        assert!(refused(&log(&SigningKey::from_bytes(&[8; 32]), 2)).contains("different"));
    });
}

#[test]
fn a_remembered_replacement_refuses_the_earlier_snapshot_offered_with_old_history() {
    pollster::block_on(async {
        let mut a = Author::new().await;
        let first = a.publish(FIXTURES[0], None, 10).await;
        let old = a.export().await;
        a.publish(FIXTURES[1], Some(first.contribution), 11).await;
        let new = a.export().await;
        let reader = ReaderHistory::new(
            MemoryBackend::new(),
            a.trust.clone(),
            retention(),
            ReaderLimits::default(),
        );
        reader.verify(&new, FIXTURES[1], 20).await.unwrap();
        assert!(matches!(
            reader.verify(&old, FIXTURES[0], 21).await,
            Err(ReaderHistoryError::Verification(_))
        ));
        reader.verify(&old, FIXTURES[1], 22).await.unwrap();
    });
}

#[test]
fn two_authored_branches_of_one_moot_log_refuse_together() {
    pollster::block_on(async {
        let a = Author::new().await;
        let base = a.export().await;
        let mut branches = Vec::new();
        for fixture in [FIXTURES[0], FIXTURES[1]] {
            let moot = Moot::in_memory(MootId(MOOT), a.trust.founder, retention());
            moot.import_plain_drop(base.as_slice(), DropLimits::default())
                .await
                .unwrap();
            let mut branch = Author {
                identity: InMemoryProvider::from_seed([11; 32]),
                moot,
                content: MemoryBackend::new(),
                trust: a.trust.clone(),
            };
            branch.publish(fixture, None, 10).await;
            branches.push(branch.export().await);
        }
        for (history, fixture) in branches.iter().zip(FIXTURES) {
            verify(&a.trust, history, fixture).await.unwrap();
        }
        let backend = MemoryBackend::new();
        let reader = ReaderHistory::new(
            backend,
            a.trust.clone(),
            retention(),
            ReaderLimits::default(),
        );
        reader.verify(&branches[0], FIXTURES[0], 20).await.unwrap();
        assert!(reader.verify(&branches[1], FIXTURES[1], 21).await.is_err());
        reader.verify(&branches[0], FIXTURES[0], 22).await.unwrap();
    });
}
