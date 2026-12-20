mod binding;
#[cfg(feature = "relay-pool-i2p")]
mod i2p_offer;
#[cfg(feature = "relay-pool-i2p")]
pub mod host;
mod offers;
mod control;
mod store;
#[cfg(test)]
mod tests;
mod view;

use super::MootId;
use identity::IdentityProvider;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use stickleback::DataKeyring;

#[cfg(feature = "relay-pool-i2p")]
pub use i2p_offer::{I2pClientOffer, VerifiedI2pOffer};
pub use binding::{
    BINDING_VERSION, CarrierBinding, PoolCarrier, contribution_binding_salt, control_binding_salt,
};
pub use offers::{ClientOffer, LiveOffer, OfferBook, OfferProbe};
pub use control::ControlPeer;
pub use store::{PoolExt, PoolStore};
pub use view::{PoolAuthorization, PoolView};

pub const RELAY_POOL_LANE: &str = "gemot/relay/private/v1";
pub type PoolKeys = Arc<dyn Fn() -> Arc<DataKeyring> + Send + Sync>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolPolicy {
    pub moot: MootId,
    pub pool: [u8; 32],
    pub coordination: [u8; 32],
    pub constitution_revision: proofs::Digest,
    pub revision: [u8; 32],
    pub service_key: [u8; 32],
    pub max_records: usize,
    pub max_lease_ms: u64,
    pub max_authority_age_ms: u64,
    pub authority_expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolContribution {
    pub version: u8,
    pub device: [u8; 32],
    pub service_key: [u8; 32],
    pub binding: CarrierBinding,
    pub max_bytes: u64,
    pub bytes_per_second: u64,
    pub max_sessions: u32,
    pub not_before_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolTarget {
    pub id: [u8; 32],
    pub recipient_key: [u8; 32],
    pub max_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PoolEvent {
    Contribute(PoolContribution),
    Withdraw { device: [u8; 32] },
    RegisterTarget(PoolTarget),
}

#[derive(Debug, thiserror::Error)]
pub enum PoolError {
    #[error("invalid private relay record")]
    Invalid,
    #[error("relay authority unavailable")]
    Unauthorized,
    #[error("relay control capacity exhausted")]
    Capacity,
    #[error("relay control storage failed")]
    Storage,
}

pub fn relay_cap(pool: [u8; 32], action: &str) -> Result<servitor::Cap, PoolError> {
    if !matches!(action, "contribute" | "manage" | "use") {
        return Err(PoolError::Invalid);
    }
    let id: String = pool.iter().map(|byte| format!("{byte:02x}")).collect();
    servitor::Cap::scope(&format!("moot/relay/{id}/{action}")).map_err(|_| PoolError::Invalid)
}

fn record_salt(pool: [u8; 32], event: &PoolEvent) -> Vec<u8> {
    let (kind, id) = match event {
        PoolEvent::Contribute(c) => (b"device/".as_slice(), c.device),
        PoolEvent::Withdraw { device } => (b"withdraw/".as_slice(), *device),
        PoolEvent::RegisterTarget(target) => (b"target/".as_slice(), target.id),
    };
    [b"gemot/relay/record/v1/".as_slice(), &pool, kind, &id].concat()
}

impl PoolContribution {
    #[expect(
        clippy::too_many_arguments,
        reason = "Each bound offer field is explicit; none has a default"
    )]
    pub fn bind<I: IdentityProvider + ?Sized>(
        identity: &I,
        pool: [u8; 32],
        device: [u8; 32],
        service_key: [u8; 32],
        max_bytes: u64,
        bytes_per_second: u64,
        max_sessions: u32,
        not_before_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, PoolError> {
        let binding = CarrierBinding::sign(
            identity,
            binding::BindingRole::Contribution,
            pool,
            device,
            service_key,
        )?;
        Ok(Self {
            version: BINDING_VERSION,
            device,
            service_key,
            binding,
            max_bytes,
            bytes_per_second,
            max_sessions,
            not_before_ms,
            expires_at_ms,
        })
    }

    pub(crate) fn owner(&self, pool: [u8; 32]) -> Result<[u8; 32], PoolError> {
        if self.version != BINDING_VERSION {
            return Err(PoolError::Invalid);
        }
        self.binding.check(
            binding::BindingRole::Contribution,
            pool,
            self.device,
            self.service_key,
        )
    }
}
