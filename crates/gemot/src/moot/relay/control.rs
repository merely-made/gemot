// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! Operator-private endpoint bindings. Version 2: the control endpoint is the
//! device's control carrier for the pool, bound by the owner's signature made
//! in custody (dramatis persona document D108).
use super::binding::{BINDING_VERSION, BindingRole, CarrierBinding};
use super::PoolError;
use identity::IdentityProvider;
use serde::{Deserialize, Serialize};

/// Private bootstrap input. Never include this lineage in a client offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPeer {
    /// Record version, [`BINDING_VERSION`]; a version 1 peer is refused.
    pub version: u8,
    /// The enrollment this endpoint belongs to.
    pub device: [u8; 32],
    /// The device's control carrier for the pool, the endpoint's key.
    pub carrier: [u8; 32],
    /// The owner's signature over the pool, enrollment and carrier.
    pub binding: CarrierBinding,
}
impl ControlPeer {
    /// Bind this device's control carrier, signed where `identity` keeps the
    /// persona's key.
    ///
    /// # Errors
    /// Whatever the identity refused.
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
    /// The endpoint key and the owner whose signature binds it to `pool`.
    ///
    /// # Errors
    /// A version 1 peer, or a binding that does not verify for this pool.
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
