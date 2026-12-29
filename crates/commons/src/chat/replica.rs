use super::*;

impl<B: Backend + Clone> ChatReplica<B> {
    pub fn new(
        backend: B,
        space_id: [u8; 32],
        signing_seed: [u8; 32],
        keys: impl Into<GroupKeys>,
    ) -> Self {
        debug_assert_eq!(COMMONS_CHAT_PROFILE.mode, GroupEncryptionMode::Data);
        let signer = crate::seed_writer(signing_seed);
        let stable_author = signer.public_key();
        Self {
            store: MunimentStore::new(backend),
            space_id,
            signer,
            stable_author,
            author_attestation: None,
            keys: keys.into(),
            retention: COMMONS_CHAT_PROFILE,
            checkpoint_authority: None,
            parking: Parking::new(COMMONS_CHAT_LANE, space_id),
        }
    }

    pub fn for_listed(
        backend: B,
        space_id: [u8; 32],
        signer: Writer,
        keys: impl Into<GroupKeys>,
        place: [u8; 32],
        check: stickleback::PlaceWriterCheck,
    ) -> Result<Self, &'static str> {
        let stable_author = signer.persona().ok_or("missing listed chat writer")?;
        Ok(Self {
            store: MunimentStore::new(backend), space_id, signer, stable_author,
            author_attestation: None, keys: keys.into(),
            retention: COMMONS_CHAT_PROFILE, checkpoint_authority: None,
            parking: Parking::new(COMMONS_CHAT_LANE, space_id).listed(place, check),
        })
    }

    pub fn for_identity(
        backend: B,
        space_id: [u8; 32],
        identity: Arc<dyn IdentityProvider>,
        keys: impl Into<GroupKeys>,
    ) -> Result<Self, ChatReplicaIdentityError> {
        debug_assert_eq!(COMMONS_CHAT_PROFILE.mode, GroupEncryptionMode::Data);
        let salt = chat_identity_salt(space_id);
        let author_attestation = identity.attest_derived_key(&salt)?;
        let master = identity.master_public_key().to_bytes();
        let signer = Writer::derived(identity, &salt)?;
        let checked = author_attestation
            .check(&salt)
            .map_err(ChatReplicaIdentityError::InvalidAttestation)?;
        if *checked.derived() != signer.public_key() {
            return Err(ChatReplicaIdentityError::WriterMismatch);
        }
        let stable_author = *checked.master();
        if stable_author != master {
            return Err(ChatReplicaIdentityError::RootMismatch);
        }
        Ok(Self {
            store: MunimentStore::new(backend),
            space_id,
            signer,
            stable_author,
            author_attestation: Some(author_attestation),
            keys: keys.into(),
            retention: COMMONS_CHAT_PROFILE,
            checkpoint_authority: None,
            parking: Parking::new(COMMONS_CHAT_LANE, space_id),
        })
    }

    #[must_use]
    pub fn with_retention(mut self, profile: GroupEncryptionProfile) -> Self {
        self.retention = profile;
        self
    }

    pub fn with_parking_limits(mut self, limits: ParkingLimits) -> Self {
        self.parking.limits = limits;
        self
    }

    pub fn stable_author(&self) -> [u8; 32] {
        self.stable_author
    }

    pub fn space_id(&self) -> [u8; 32] {
        self.space_id
    }

    pub fn set_checkpoint_authority(&mut self, authority: ChatCheckpointAuthority) {
        self.checkpoint_authority = Some(authority);
    }

    pub fn sync_store(&self) -> MunimentStore<B, ChatExt> {
        self.store.clone()
    }

    pub fn key_state(&self) -> Result<Vec<u8>, GroupCryptoError> {
        self.keys.to_bytes()
    }

    pub fn keys(&self) -> &GroupKeys {
        &self.keys
    }

    pub async fn projection(&self) -> Result<ChatProjection, ChatError> {
        self.projection_with_authority(&AllowAllAuthority).await
    }

    pub async fn projection_with_authority<A: CommonsAuthority>(
        &self,
        authority: &A,
    ) -> Result<ChatProjection, ChatError> {
        self.load_retained()
            .await?
            .fold(&self.keys.current(), self.space_id, authority)
    }

    #[cfg(test)]
    pub(super) async fn load_data_operations(&self) -> Result<Vec<StoredChatOperation>, ChatError> {
        Ok(self.load_retained().await?.data)
    }
}
