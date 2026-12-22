use gemot::moot::{CollectionRef, LogHandoff, Moot, MootId, MootRetentionSettings};
use muniment::MemoryBackend;
use serde::{Deserialize, Serialize};
use stickleback::DropLimits;
use stickleback::edition::{Edition, EditionChain, EditionId};

use super::{
    OpenedSite, PublicationError, SiteBindingV1, SiteRevisionPolicy, open, refuse,
    selected_manifest, snapshot_schema,
};
use crate::{MAX_ENCODED_SNAPSHOT_BYTES, PublishedSnapshotV1};

pub mod history;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReaderTrust {
    pub founder: [u8; 32],
    pub collection: CollectionRef,
}

impl ReaderTrust {
    pub fn for_address(
        address: &crate::address::KnotAddress,
        founder: [u8; 32],
    ) -> Result<(Self, &str), PublicationError> {
        let parts = address
            .collection()
            .ok_or_else(|| refuse("Address is not a governed .moot address"))?;
        let trust = Self {
            founder,
            collection: CollectionRef {
                moot_id: parts.moot_id,
                collection_id: gemot::moot::CollectionId(parts.collection_id),
            },
        };
        Ok((trust, parts.page))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ReaderLimits {
    pub max_history_bytes: usize,
    pub drop: DropLimits,
}

impl Default for ReaderLimits {
    fn default() -> Self {
        Self {
            max_history_bytes: 8 * 1024 * 1024,
            drop: DropLimits {
                max_records: 4096,
                max_record_bytes: 1024 * 1024,
                max_manifest_bytes: 1024 * 1024,
                ..DropLimits::default()
            },
        }
    }
}

pub use crate::remembered::EvidenceScope;

#[derive(Clone, Debug)]
pub struct VerifiedPublication {
    pub site: OpenedSite,
    pub evaluated_at_ms: u64,
    pub scope: EvidenceScope,
    pub continues: Option<LogHandoff>,
}

impl VerifiedPublication {
    pub fn resolve_log<'a>(&self, log: &'a EditionChain) -> Result<&'a Edition, PublicationError> {
        let handoff = self
            .continues
            .as_ref()
            .ok_or_else(|| refuse("Collection does not continue a site log"))?;
        if *log.key() != handoff.log_key {
            return Err(refuse("Collection continues a different site log"));
        }
        let last = log
            .get(&EditionId(handoff.edition))
            .filter(|edition| edition.seq_num == handoff.seq_num)
            .ok_or_else(|| refuse("Site log does not hold the handed-off edition"))?;
        if log.head().id != last.id {
            return Err(refuse("Site log published past its hand-off"));
        }
        Ok(last)
    }
}

pub async fn verify_reader_evidence(
    trust: &ReaderTrust,
    history: &[u8],
    snapshot_bytes: &[u8],
    retention: MootRetentionSettings,
    at_ms: u64,
    limits: ReaderLimits,
) -> Result<VerifiedPublication, PublicationError> {
    if history.len() > limits.max_history_bytes {
        return Err(refuse("Reader authority evidence exceeds the byte limit"));
    }
    if snapshot_bytes.len() > MAX_ENCODED_SNAPSHOT_BYTES {
        return Err(refuse("Reader snapshot exceeds the byte limit"));
    }
    let snapshot =
        PublishedSnapshotV1::decode(snapshot_bytes).map_err(PublicationError::Refused)?;
    let moot = Moot::in_memory(MootId(trust.collection.moot_id), trust.founder, retention);
    moot.import_plain_drop(history, limits.drop).await?;
    let mut content = MemoryBackend::new();
    let binding = SiteBindingV1 {
        version: 1,
        collection: trust.collection,
        revision: SiteRevisionPolicy::FollowCollection,
    };
    let selection = super::binding_selection(&moot, &binding, at_ms).await?;
    let expected = selected_manifest(&moot, &selection, at_ms).await?;
    if expected != eidetic::ManifestId::of_blob(snapshot_bytes) {
        return Err(refuse(
            "Reader snapshot does not match the selected contribution",
        ));
    }
    eidetic::schema_def::bootstrap_meta_schema(&mut content).await?;
    eidetic::schema_def::save_schema(
        &mut content,
        &snapshot_schema(),
        eidetic::PrivacyClass::PublicPortable,
        eidetic::ProvenanceRecord::self_imported("reader verification schema"),
        eidetic::TrustEnvelope::self_asserted(),
        eidetic::Timestamp(at_ms),
    )
    .await?;
    eidetic::typed::save_typed(
        &mut content,
        &snapshot,
        vec![],
        eidetic::PrivacyClass::PublicPortable,
        eidetic::ProvenanceRecord::self_imported("reader verified publication bytes"),
        eidetic::TrustEnvelope::self_asserted(),
        eidetic::Timestamp(at_ms),
    )
    .await?;
    let site = open(&moot, &mut content, &selection, at_ms).await?;
    let continues = moot
        .authorized_collection(trust.collection.collection_id, at_ms)
        .await?
        .and_then(|view| view.continues);
    Ok(VerifiedPublication {
        site,
        evaluated_at_ms: at_ms,
        scope: EvidenceScope::SuppliedHistoryOnly,
        continues,
    })
}
