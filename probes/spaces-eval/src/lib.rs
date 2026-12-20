pub mod mapstore;

use p2core::traits::{Digest, Provenance};
use p2core::{Hash, Header, Operation, SigningKey, VerifyingKey};
use std::borrow::Borrow;

use mapstore::{MapError, MapStore};
use p2enc::Rng;
use p2spaces::manager::{Manager, ManagerError};
use p2spaces::member::AuthenticatedMember;
use p2spaces::{Config, Credentials, Forge, MemberStatus, SpacesArgs};

pub type TestConditions = ();

#[derive(Clone, Debug)]
pub struct TestOperation(Operation<SpacesArgs<TestConditions>>);

impl Borrow<SpacesArgs<TestConditions>> for TestOperation {
    fn borrow(&self) -> &SpacesArgs<TestConditions> {
        &self.0.header.extensions
    }
}

impl Digest<Hash> for TestOperation {
    fn hash(&self) -> Hash {
        self.0.hash
    }
}

impl Provenance<VerifyingKey> for TestOperation {
    fn author(&self) -> VerifyingKey {
        self.0.author()
    }

    fn verify(&self) -> bool {
        self.0.verify()
    }
}

#[derive(Clone, Debug)]
pub struct MapForge {
    store: MapStore,
    key: SigningKey,
}

impl Forge<TestConditions> for MapForge {
    type Message = TestOperation;
    type Error = MapError;

    fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }

    async fn forge(&self, args: SpacesArgs<TestConditions>) -> Result<Self::Message, MapError> {
        tokio::task::yield_now().await;
        let (seq_num, backlink) = self
            .store
            .latest_of(&self.key.verifying_key())
            .map(|operation| (operation.0.header.seq_num + 1, Some(operation.0.hash)))
            .unwrap_or((0, None));
        let header = Header::builder()
            .seq_num(seq_num)
            .backlink(backlink)
            .build(&self.key, args);
        let operation = TestOperation(Operation::from_parts(header, None));
        self.store.put_operation(&operation);
        Ok(operation)
    }
}

pub type MapManager = Manager<MapStore, MapForge, TestConditions>;
pub type MapManagerError = ManagerError<MapForge, TestConditions>;

pub struct MapPeer {
    pub manager: MapManager,
    pub store: MapStore,
    pub credentials: Credentials,
}

impl MapPeer {
    pub fn new(seed: u8) -> Self {
        let rng = Rng::from_seed([seed; 32]);
        let credentials = Credentials::from_rng(&rng).unwrap();
        Self::reopen(MapStore::default(), credentials, rng)
    }

    pub fn reopen(store: MapStore, credentials: Credentials, rng: Rng) -> Self {
        let forge = MapForge {
            store: store.clone(),
            key: credentials.signing_key(),
        };
        let manager = MapManager::new_with_config(
            store.clone(),
            forge,
            Credentials::from_keys(credentials.signing_key(), credentials.identity_secret()),
            Config::default(),
            rng,
        )
        .unwrap();
        Self {
            manager,
            store,
            credentials,
        }
    }

    pub async fn me(&self) -> Result<AuthenticatedMember, MapManagerError> {
        if self.manager.is_key_bundle_rotation_due().await? {
            self.manager.rotate_key_bundle().await?;
        }
        match self.manager.me().await? {
            MemberStatus::NotAvailable | MemberStatus::Expired => unreachable!("rotated above"),
            MemberStatus::Healthy(member) | MemberStatus::RotationDue(member) => Ok(member),
        }
    }

    pub async fn receive(
        &self,
        operation: &TestOperation,
    ) -> Result<Vec<p2spaces::Event<TestConditions>>, MapManagerError> {
        self.store.put_operation(operation);
        self.manager.process(operation).await
    }
}

pub async fn exchange_bundles(peers: &[&MapPeer]) {
    for peer in peers {
        let me = peer.me().await.unwrap();
        for other in peers {
            if other.manager.id() != peer.manager.id() {
                other.manager.register_member(&me).await.unwrap();
            }
        }
    }
}
