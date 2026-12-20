use crate::{PublishedSnapshotV1, Site};
use gemot::moot::{CollectionVersion, ContributionRef, Moot};
pub use site_model::publication::*;

pub struct SavedSitePublication {
    pub snapshot: PublishedSnapshotV1,
    pub receipt: SitePublishReceipt,
}

impl Site {
    #[allow(clippy::too_many_arguments)]
    pub async fn publish_to_collection<
        B: muniment::Backend + Clone,
        P: personae::IdentityProvider + ?Sized,
    >(
        &self,
        moot: &Moot<B>,
        identity: &P,
        content: &mut dyn muniment::Backend,
        observed: &CollectionVersion,
        replace: Option<ContributionRef>,
        title: String,
        at_ms: u64,
    ) -> Result<SavedSitePublication, SitePublishError> {
        let snapshot = self
            .publication()
            .and_then(|publication| publication.to_snapshot_v1())
            .map_err(|reason| SitePublishError {
                reason,
                contribution: None,
                collection_operations: vec![],
            })?;
        let receipt = publish_public_snapshot(
            moot, identity, content, &snapshot, observed, replace, title, at_ms,
        )
        .await?;
        Ok(SavedSitePublication { snapshot, receipt })
    }
}
