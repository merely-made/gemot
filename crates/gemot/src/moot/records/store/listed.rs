//! A record that names a persona is never accepted on the strength of the
//! name. Only a directory entry in this place can bind the signed header.
use super::*;
use crate::moot::records::wire::listed_operation;
use p2panda_core::Header;
use stickleback::Writer;

pub(super) const WAIT: &str = "record-awaiting-documents";
const PREFIX: &str = "record-wait/v1/";

impl MootPolicy<'_> {
    pub(super) fn check_writer(&self, op: &Operation<MootExt>) -> Result<(), Reject> {
        let signed = Header::<MootExt>::decode(&op.header.encode())
            .map_err(|e| Reject::new("record-header", e.to_string()))?;
        if signed.extensions != op.header.extensions {
            return Err(Reject::new("record-header", "unsigned record extension"));
        }
        let Some(named) = signed.extensions.persona else {
            return stable_author(op)
                .map(drop)
                .map_err(|e| Reject::new("invalid-moot-author", e.to_string()));
        };
        if signed.extensions.author_attestation.is_some() {
            return Err(Reject::new("record-author", "conflicting writer proofs"));
        }
        let writers = self.writers.ok_or_else(|| {
            Reject::new(
                "record-no-directory",
                "listed records require a place directory",
            )
        })?;
        if !writers.for_place(self.moot_id) {
            return Err(Reject::new("record-place", "wrong place directory"));
        }
        writers
            .author(named, *signed.verifying_key.as_bytes())
            .map(drop)
            .map_err(|e| {
                let code = if e == Unlisted::Pending {
                    WAIT
                } else {
                    "record-unlisted"
                };
                Reject::new(code, e.to_string())
            })
    }
}

impl<B: Backend + Clone> MootStore<B> {
    pub(crate) fn with_directory(mut self, directory: PlaceDirectory<B>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub(super) async fn writers(&self) -> Result<Option<PlaceWriters>, MootStoreError> {
        match &self.directory {
            Some(directory) => Ok(Some(directory.snapshot().await?)),
            None => Ok(None),
        }
    }

    pub(crate) fn subject<P: IdentityProvider + ?Sized>(&self, identity: &P) -> [u8; 32] {
        if self.writer.is_some() {
            identity.persona_public_key().to_bytes()
        } else {
            identity.master_public_key().to_bytes()
        }
    }

    async fn require_writer(&self, writer: &Writer) -> Result<PlaceWriters, MootStoreError> {
        let named = writer.persona().ok_or(SigningRefusal::InvalidWriter)?;
        let writers = self.writers().await?.ok_or(SigningRefusal::InvalidWriter)?;
        writers
            .author(named, writer.public_key())
            .map_err(|_| SigningRefusal::InvalidWriter)?;
        Ok(writers)
    }

    pub(crate) async fn bind(&mut self, writer: Writer) -> Result<(), MootStoreError> {
        self.require_writer(&writer).await?;
        self.writer = Some(writer);
        Ok(())
    }

    pub fn place_writer(&self) -> Option<&Writer> {
        self.writer.as_ref()
    }

    pub(super) async fn prepare_listed(
        &self,
        writer: &Writer,
        moot: [u8; 32],
        event: &MootEvent,
    ) -> Result<Operation<MootExt>, MootStoreError> {
        if !self.require_writer(writer).await?.for_place(moot) {
            return Err(SigningRefusal::InvalidWriter.into());
        }
        let key = VerifyingKey::from_bytes(&writer.public_key())
            .map_err(|_| SigningRefusal::InvalidWriter)?;
        let (seq, previous) = match self.latest_in(&key, event.log_id()).await? {
            None => (0, None),
            Some(op) => (
                op.header
                    .seq_num
                    .checked_add(1)
                    .ok_or(SigningRefusal::InvalidWriter)?,
                Some(*op.hash.as_bytes()),
            ),
        };
        Ok(listed_operation(writer, moot, event, seq, previous)?)
    }

    pub(super) async fn hold(&self, op: &Operation<MootExt>) -> Result<(), MootStoreError> {
        crate::moot::directory::waiting::hold(self.store.backend(), PREFIX, op).await?;
        Ok(())
    }

    pub(crate) async fn reconsider(&self, moot: [u8; 32]) -> Result<(), MootStoreError> {
        if self.directory.is_none() {
            return Ok(());
        }
        let backend = self.store.backend();
        use crate::moot::directory::waiting;
        for key in waiting::pending(backend, PREFIX).await? {
            let Some(op) = waiting::load(backend, &key).await? else {
                continue;
            };
            match self.accept_outcome(moot, &op).await {
                Err(MootStoreError::Process(ProcessError::Rejected(e))) if e.code == WAIT => {
                    continue;
                }
                Err(MootStoreError::Process(ProcessError::MissingPredecessor { .. })) => continue,
                Ok(_)
                | Err(MootStoreError::Process(
                    ProcessError::Rejected(_)
                    | ProcessError::StaleOperation { .. }
                    | ProcessError::Backlink(_),
                )) => {}
                Err(e) => return Err(e),
            }
            backend.delete(&key).await?;
        }
        Ok(())
    }
}
