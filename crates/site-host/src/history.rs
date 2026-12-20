pub use site_model::history::*;

use crate::Site;

impl Site {
    pub fn history_id(&self) -> SiteId {
        let mut hash = blake3::Hasher::new();
        hash.update(b"knot-saved-site-folder-v1\0");
        hash.update(self.root().as_os_str().as_encoded_bytes());
        SiteId(*hash.finalize().as_bytes())
    }

    pub async fn checkpoint<B: muniment::Backend + Sync>(
        &self,
        history: &SiteHistory<B>,
        checkpoint: Checkpoint,
    ) -> Result<SiteRevision, HistoryError> {
        let snapshot = self
            .publication()
            .and_then(|publication| publication.to_snapshot_v1())
            .map_err(HistoryError::Invalid)?;
        history
            .record(self.history_id(), &snapshot, checkpoint)
            .await
    }
}
