```no_run
use eidetic::{Store, ManifestId, PrivacyClass, ProvenanceRecord, Timestamp, TrustEnvelope};
use gemot_site::{PublishedSnapshotV1, publication::snapshot_schema};
async fn retain(store: &mut dyn Store, snapshot: &PublishedSnapshotV1) -> eidetic::Result<ManifestId> {
eidetic::schema_def::bootstrap_meta_schema(store).await?;
eidetic::schema_def::save_schema(
    store, &snapshot_schema(), PrivacyClass::PublicPortable,
    ProvenanceRecord::self_imported("mere-site schema"),
    TrustEnvelope::self_asserted(), Timestamp(1),
).await?;
let id = eidetic::typed::save_typed(
    store, snapshot, vec![], PrivacyClass::PublicPortable,
    ProvenanceRecord::self_imported("explicit saved-site export"),
    TrustEnvelope::self_asserted(), Timestamp(2),
).await?;
Ok(id)
}
```
