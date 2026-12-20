use super::binding::{BINDING_VERSION, BindingRole, CarrierBinding};
use super::PoolError;
use identity::IdentityProvider;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPeer {
    pub version: u8,
    pub device: [u8; 32],
    pub carrier: [u8; 32],
    pub binding: CarrierBinding,
}
impl ControlPeer {
    pub fn bind<I: IdentityProvider + ?Sized>(
        identity: &I,
        pool: [u8; 32],
        device: [u8; 32],
        carrier: [u8; 32],
    ) -> Result<Self, PoolError> {
        Ok(Self {
            version: BINDING_VERSION,
            device,
            carrier,
            binding: CarrierBinding::sign(identity, BindingRole::Control, pool, device, carrier)?,
        })
    }
    pub fn binding(&self, pool: [u8; 32]) -> Result<([u8; 32], [u8; 32]), PoolError> {
        if self.version != BINDING_VERSION {
            return Err(PoolError::Invalid);
        }
        let owner = self
            .binding
            .check(BindingRole::Control, pool, self.device, self.carrier)?;
        Ok((self.carrier, owner))
    }
}
