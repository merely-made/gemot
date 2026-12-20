use super::{PoolError, PoolPolicy, PoolTarget};
use identity::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, IdentityProvider};
use murm_relay::{
    RelayRequest,
    i2p::{I2pAddress, I2pRelayChannel, I2pRelayStream, I2pRoute, I2pSession},
};
use p2panda_core::cbor::encode_cbor;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct I2pClientOffer {
    pub pool: [u8; 32],
    pub alias: [u8; 32],
    pub target: [u8; 32],
    pub worker_key: [u8; 32],
    pub recipient_key: [u8; 32],
    pub destination: String,
    pub expires_at_ms: u64,
}

impl I2pClientOffer {
    fn bytes(&self) -> Result<Vec<u8>, PoolError> {
        I2pAddress::parse(&self.destination).map_err(|_| PoolError::Invalid)?;
        let bytes = encode_cbor(self).map_err(|_| PoolError::Invalid)?;
        Ok([b"gemot/relay/client/i2p/v1/".as_slice(), &bytes].concat())
    }
    pub fn sign(&self, policy: &PoolPolicy, key: &Ed25519Keypair) -> Result<[u8; 64], PoolError> {
        if self.pool != policy.pool || key.public_key().to_bytes() != policy.service_key {
            return Err(PoolError::Unauthorized);
        }
        Ok(key.sign(&self.bytes()?).to_bytes())
    }
    pub fn verify(
        &self,
        pool: [u8; 32],
        service_key: [u8; 32],
        signature: [u8; 64],
        recipient: &PoolTarget,
        now_ms: u64,
        max_lease_ms: u64,
    ) -> Result<VerifiedI2pOffer, PoolError> {
        let remaining = self
            .expires_at_ms
            .checked_sub(now_ms)
            .filter(|remaining| *remaining > 0 && *remaining <= max_lease_ms)
            .ok_or(PoolError::Unauthorized)?;
        let key = Ed25519PublicKey::from_bytes(&service_key).map_err(|_| PoolError::Invalid)?;
        if self.pool != pool
            || self.target != recipient.id
            || self.recipient_key != recipient.recipient_key
            || !key.verify(&self.bytes()?, &Ed25519Signature::from_bytes(&signature))
        {
            return Err(PoolError::Unauthorized);
        }
        Ok(VerifiedI2pOffer {
            route: I2pRoute {
                address: I2pAddress::parse(&self.destination).map_err(|_| PoolError::Invalid)?,
                service_key: self.worker_key,
            },
            request: RelayRequest {
                pool: self.pool,
                target: self.target,
            },
            recipient_key: recipient.recipient_key,
            expires: Instant::now()
                .checked_add(Duration::from_millis(remaining))
                .ok_or(PoolError::Invalid)?,
        })
    }
}

pub struct VerifiedI2pOffer {
    route: I2pRoute,
    request: RelayRequest,
    recipient_key: [u8; 32],
    expires: Instant,
}
impl std::fmt::Debug for VerifiedI2pOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedI2pOffer { profile: i2p, private }")
    }
}
impl VerifiedI2pOffer {
    pub fn recipient_key(&self) -> [u8; 32] {
        self.recipient_key
    }
    pub async fn open<I: IdentityProvider>(
        &self,
        channel: &I2pRelayChannel,
        session: &I2pSession,
        key: &Ed25519Keypair,
        credentials: murm_relay::Credentials<'_, I>,
    ) -> Result<I2pRelayStream, PoolError> {
        if Instant::now() >= self.expires {
            return Err(PoolError::Unauthorized);
        }
        tokio::time::timeout_at(
            self.expires,
            channel.open(session, &self.route, key, credentials, self.request),
        )
        .await
        .map_err(|_| PoolError::Unauthorized)?
        .map_err(|_| PoolError::Unauthorized)
    }
}
