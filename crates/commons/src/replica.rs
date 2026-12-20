use super::*;

impl<B: Backend + Clone + Send + Sync + 'static> Replica<B> {
    pub fn new(backend: B, container: [u8; 32], signing_seed: [u8; 32]) -> Self {
        let signer = seed_writer(signing_seed);
        let writer = WriterId(signer.public_key());
        Self {
            store: MunimentStore::new(backend),
            container,
            writer,
            signer,
            writer_attestation: None,
        }
    }

    pub fn for_identity(
        backend: B,
        container: [u8; 32],
        identity: Arc<dyn IdentityProvider>,
    ) -> Result<Self, ReplicaIdentityError> {
        let (writer, signer, writer_attestation) = derived_writer(identity, container)?;
        Ok(Self {
            store: MunimentStore::new(backend),
            container,
            writer,
            signer,
            writer_attestation: Some(writer_attestation),
        })
    }

    pub fn sync_store(&self) -> MunimentStore<B, CommonsExt> {
        self.store.clone()
    }

    pub async fn join(
        &self,
        host: &murm_sync::SpaceHost,
        peers: &impl murm_sync::PeerSource,
    ) -> Result<murm_sync::JoinedSpace<CommonsExt>, stickleback::JoinError> {
        let accept_store = self.store.clone();
        let container = self.container;
        murm_sync::JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            stickleback::lane_id(COMMONS_GRAPH_LANE, container),
            self.sync_store(),
            container,
            move |operation: Operation<CommonsExt>| {
                let store = accept_store.clone();
                async move {
                    accept_into(&store, container, &operation)
                        .await
                        .unwrap_or(false)
                }
            },
        )
        .await
    }

    pub fn writer(&self) -> WriterId {
        self.writer
    }

    pub async fn edit(
        &mut self,
        edit: impl FnOnce(&mut GraphLog<Container, Relation>),
    ) -> Result<Operation<CommonsExt>, ReplicaError> {
        let records = load_plaintext_records(&self.store, self.container).await?;
        let author = self.signer.public_key();
        let authored = author_batch(&records, self.writer, author, edit)?;
        let op = writer_operation(
            &self.signer,
            self.container,
            &authored.batch,
            authored.parents,
            authored.seq_num,
            authored.backlink,
            self.writer_attestation.clone(),
        )?;
        self.accept(&op).await?;
        Ok(op)
    }

    pub async fn accept(
        &self,
        op: &Operation<CommonsExt>,
    ) -> Result<bool, stickleback::ProcessError> {
        accept_into(&self.store, self.container, op).await
    }

    pub async fn materialize(&self) -> Result<GraphLog<Container, Relation>, MaterializeError> {
        materialize(&self.store, self.container).await
    }

    pub async fn projection(&self) -> Result<CommonsProjection, MaterializeError> {
        materialize_projection(&self.store, self.container).await
    }

    pub async fn projection_with_authority<A: CommonsAuthority>(
        &self,
        authority: &A,
    ) -> Result<CommonsProjection, MaterializeError> {
        materialize_with_authority(&self.store, self.container, authority).await
    }
}
