use super::*;
use crate::moot::directory::waiting;
use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationRevocation,
    SignedDelegationCertificate, SignedDelegationRevocation, delegation_signing_salt,
};

// The inner issuer and outer writer must be the same key. Its self-attestation
// establishes possession only; the directory supplies the persona binding.
fn self_attestation(
    writer: &dyn WriterKey,
    scope: &CapabilityScope,
) -> Result<insigne::DerivedKeyAttestation, SigningRefusal> {
    let key = writer.public_key();
    let msg = insigne::DerivedKeyAttestation::message(&key, &key, &delegation_signing_salt(scope));
    Ok(insigne::DerivedKeyAttestation::from_parts(key, key, writer.sign(&msg)?.to_vec()))
}

impl MootDelegationEvent {
    pub fn issue_as(
        writer: &dyn WriterKey,
        certificate: DelegationCertificate,
    ) -> Result<Self, SigningRefusal> {
        if certificate.issuer != writer.public_key() {
            return Err(SigningRefusal::WrongSignature);
        }
        let attestation = self_attestation(writer, &certificate.scope)?;
        let signature = writer.sign(&certificate.signing_bytes())?;
        Ok(Self::Issued(SignedDelegationCertificate::from_parts(
            certificate, attestation, signature.to_vec(),
        )))
    }

    pub fn revoke_as(
        writer: &dyn WriterKey,
        statement: DelegationRevocation,
    ) -> Result<Self, SigningRefusal> {
        if statement.issuer != writer.public_key() {
            return Err(SigningRefusal::WrongSignature);
        }
        let attestation = self_attestation(writer, &statement.scope)?;
        let signature = writer.sign(&statement.signing_bytes())?;
        Ok(Self::Revoked(SignedDelegationRevocation::from_parts(
            statement, attestation, signature.to_vec(),
        )))
    }
}

pub(super) const WAIT: &str = "delegation-awaiting-documents";
const PREFIX: &str = "delegation-wait/v1/";

impl<B: Backend + Clone> MootDelegationStore<B> {
    pub(super) async fn processor(&self)
        -> Result<OperationProcessor<B, MootDelegationExt, DelegationPolicy>, MootDelegationStoreError>
    {
        let writers = match &self.directory {
            Some(directory) => Some(directory.snapshot().await?),
            None => None,
        };
        Ok(OperationProcessor::new(
            self.store.clone(), DelegationPolicy { moot_id: self.moot_id, writers },
        ))
    }

    pub(super) async fn hold(&self, op: &Operation<MootDelegationExt>) -> Result<(), MootDelegationStoreError> {
        Ok(waiting::hold(self.store.backend(), PREFIX, op).await?)
    }

    pub(crate) async fn reconsider(&self) -> Result<(), MootDelegationStoreError> {
        if self.directory.is_none() {
            return Ok(());
        }
        let backend = self.store.backend();
        let held = waiting::pending(backend, PREFIX).await?;
        if held.is_empty() {
            return Ok(());
        }
        let processor = self.processor().await?;
        for key in held {
            let Some(op) = waiting::load(backend, &key).await? else { continue };
            match processor.process(&op).await {
                Err(ProcessError::Rejected(reason)) if reason.code == WAIT => continue,
                Err(ProcessError::MissingPredecessor { .. }) => continue,
                Err(ProcessError::Store(error)) => return Err(error.into()),
                // Duplicate, accepted, or positively refused.
                _ => {}
            }
            backend.delete(&key).await?;
        }
        Ok(())
    }
}

pub(super) fn check(
    writers: Option<&PlaceWriters>,
    persona: [u8; 32],
    author: [u8; 32],
    event: &MootDelegationEvent,
) -> Result<(), Unlisted> {
    let issuer = match event {
        MootDelegationEvent::Issued(signed) => signed.certificate.issuer,
        MootDelegationEvent::Revoked(signed) => signed.revocation.issuer,
    };
    if issuer != author || event.signer() != Some(author) {
        return Err(Unlisted::WrongWriter);
    }
    writers.ok_or(Unlisted::WrongWriter)?.author(persona, author)?;
    Ok(())
}

type CheckedEvent = (MootDelegationEvent, Option<[u8; 32]>, bool);

impl<B: Backend + Clone> MootDelegationStore<B> {
    pub(crate) fn with_directory(mut self, directory: PlaceDirectory<B>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub async fn author_listed(
        &self,
        holder: [u8; 32],
        writer: &dyn WriterKey,
        rules: &ConstitutionRules,
        event: MootDelegationEvent,
    ) -> Result<Operation<MootDelegationExt>, MootDelegationStoreError> {
        let directory = self.directory.as_ref().ok_or(Unlisted::WrongWriter)?;
        let writers = directory.snapshot().await?;
        check(Some(&writers), holder, writer.public_key(), &event)?;
        self.preflight(writer, rules, &event, Some(holder)).await?;
        self.author_event(writer, &event, Some(holder)).await
    }

    pub(super) async fn checked_events(&self) -> Result<Vec<CheckedEvent>, MootDelegationStoreError> {
        let ops = self.operations().await?;
        let writers = match &self.directory {
            Some(directory) => Some(directory.snapshot().await?),
            None => None,
        };
        let mut admitted = Vec::new();
        for op in ops {
            let event = from_operation(&op).map_err(|_| MootDelegationStoreError::Malformed)?;
            let holder = op.header.extensions.persona;
            let departed = if let Some(persona) = holder {
                let author = *op.header.verifying_key.as_bytes();
                match check(writers.as_ref(), persona, author, &event) {
                    Ok(()) => false,
                    // Keep the grant for history. Its authority and descendants end.
                    Err(Unlisted::Removed) => true,
                    Err(_) => continue,
                }
            } else {
                false
            };
            admitted.push((event, holder, departed));
        }
        Ok(admitted)
    }
}
