use super::{PoolError, PoolPolicy, PoolView};
use identity::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};
use p2panda_core::cbor::encode_cbor;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::Instant;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OfferProbe {
    pub pool: [u8; 32],
    pub device: [u8; 32],
    pub nonce: [u8; 32],
    pub lease_ms: u64,
}

impl OfferProbe {
    pub fn signing_bytes(&self) -> Vec<u8> {
        [
            b"gemot/relay/liveness/v1/".as_slice(),
            &encode_cbor(self).expect("fixed offer probe"),
        ]
        .concat()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LiveOffer {
    pub pool: [u8; 32],
    pub device: [u8; 32],
    pub service_key: [u8; 32],
    pub expires: Instant,
}

#[derive(Default)]
pub struct OfferBook {
    pending: BTreeMap<[u8; 32], (OfferProbe, Instant, u64)>,
    live: BTreeMap<[u8; 32], LiveOffer>,
}

impl OfferBook {
    pub fn probe(
        &mut self,
        view: &PoolView,
        device: [u8; 32],
        lease_ms: u64,
        now_ms: u64,
    ) -> Result<OfferProbe, PoolError> {
        let contribution = view.contribution(device).ok_or(PoolError::Unauthorized)?;
        let lease_ms = lease_ms.min(contribution.expires_at_ms.saturating_sub(now_ms));
        if lease_ms == 0 {
            return Err(PoolError::Unauthorized);
        }
        let nonce = Ed25519Keypair::generate().public_key().to_bytes();
        let probe = OfferProbe {
            pool: view.pool,
            device,
            nonce,
            lease_ms,
        };
        self.pending
            .insert(device, (probe.clone(), Instant::now(), now_ms));
        Ok(probe)
    }

    pub fn confirm(
        &mut self,
        view: &PoolView,
        probe: &OfferProbe,
        signature: [u8; 64],
    ) -> Result<LiveOffer, PoolError> {
        let (pending, started, _) = self
            .pending
            .get(&probe.device)
            .ok_or(PoolError::Unauthorized)?;
        if pending != probe || probe.pool != view.pool {
            return Err(PoolError::Unauthorized);
        }
        let contribution = view
            .contribution(probe.device)
            .ok_or(PoolError::Unauthorized)?;
        let key = Ed25519PublicKey::from_bytes(&contribution.service_key)
            .map_err(|_| PoolError::Invalid)?;
        if !key.verify(
            &probe.signing_bytes(),
            &Ed25519Signature::from_bytes(&signature),
        ) {
            return Err(PoolError::Unauthorized);
        }
        let expires = started
            .checked_add(Duration::from_millis(probe.lease_ms))
            .ok_or(PoolError::Invalid)?;
        let offer = LiveOffer {
            pool: probe.pool,
            device: probe.device,
            service_key: contribution.service_key,
            expires,
        };
        if Instant::now() >= offer.expires {
            return Err(PoolError::Unauthorized);
        }
        self.pending.remove(&probe.device);
        self.live.insert(probe.device, offer);
        Ok(offer)
    }

    pub fn candidates(&self, view: &PoolView) -> Vec<LiveOffer> {
        self.live
            .values()
            .filter(|offer| {
                offer.pool == view.pool
                    && offer.expires > Instant::now()
                    && view
                        .contribution(offer.device)
                        .is_some_and(|c| c.service_key == offer.service_key)
            })
            .copied()
            .collect()
    }

    pub fn failed(&mut self, device: [u8; 32]) {
        self.live.remove(&device);
        self.pending.remove(&device);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClientOffer {
    pub pool: [u8; 32],
    pub alias: [u8; 32],
    pub target: [u8; 32],
    pub recipient_key: [u8; 32],
    pub native_route: String,
    pub native_host_visible: bool,
    pub expires_at_ms: u64,
}

impl ClientOffer {
    pub fn sign(&self, policy: &PoolPolicy, key: &Ed25519Keypair) -> Result<[u8; 64], PoolError> {
        if self.pool != policy.pool
            || key.public_key().to_bytes() != policy.service_key
            || !self.native_host_visible
            || self.native_route.is_empty()
            || self.native_route.len() > 4096
        {
            return Err(PoolError::Unauthorized);
        }
        let bytes = encode_cbor(self).map_err(|_| PoolError::Invalid)?;
        Ok(key
            .sign(&[b"gemot/relay/client/v1/".as_slice(), &bytes].concat())
            .to_bytes())
    }

    pub fn verify(
        &self,
        pool: [u8; 32],
        service_key: [u8; 32],
        signature: [u8; 64],
        now_ms: u64,
    ) -> Result<(), PoolError> {
        if self.pool != pool
            || !self.native_host_visible
            || self.expires_at_ms <= now_ms
            || self.native_route.is_empty()
            || self.native_route.len() > 4096
        {
            return Err(PoolError::Unauthorized);
        }
        let bytes = encode_cbor(self).map_err(|_| PoolError::Invalid)?;
        let key = Ed25519PublicKey::from_bytes(&service_key).map_err(|_| PoolError::Invalid)?;
        if !key.verify(
            &[b"gemot/relay/client/v1/".as_slice(), &bytes].concat(),
            &Ed25519Signature::from_bytes(&signature),
        ) {
            return Err(PoolError::Unauthorized);
        }
        Ok(())
    }
}
