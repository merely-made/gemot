use p2panda_core::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::CollectionRef;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHandoff {
    pub log_key: [u8; 32],
    pub seq_num: u32,
    pub edition: [u8; 32],
    pub signature: Signature,
}

impl LogHandoff {
    pub fn statement(
        collection: CollectionRef,
        log_key: &[u8; 32],
        seq_num: u32,
        edition: &[u8; 32],
    ) -> Vec<u8> {
        let mut bytes = b"gemot/log-handoff/v1\0".to_vec();
        bytes.extend_from_slice(&collection.moot_id);
        bytes.extend_from_slice(&collection.collection_id.0);
        bytes.extend_from_slice(log_key);
        bytes.extend_from_slice(&seq_num.to_be_bytes());
        bytes.extend_from_slice(edition);
        bytes
    }

    pub fn sign(
        log_key: &SigningKey,
        collection: CollectionRef,
        seq_num: u32,
        edition: [u8; 32],
    ) -> Self {
        let public = *log_key.verifying_key().as_bytes();
        let signature = log_key.sign(&Self::statement(collection, &public, seq_num, &edition));
        Self {
            log_key: public,
            seq_num,
            edition,
            signature,
        }
    }

    pub fn verifies(&self, collection: CollectionRef) -> bool {
        VerifyingKey::from_bytes(&self.log_key).is_ok_and(|key| {
            key.verify(
                &Self::statement(collection, &self.log_key, self.seq_num, &self.edition),
                &self.signature,
            )
        })
    }
}
