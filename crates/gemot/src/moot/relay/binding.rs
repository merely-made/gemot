// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! A pool's device carriers and the persona's signature binding each to its
//! pool and enrollment (dramatis persona document D108). The carriers are
//! this device's keys under labels naming the pool, one set per pool and not
//! listed in the persona's documents (D96); the binding is signed in custody.

use super::PoolError;
use identity::{
    DeviceKeyProvider, DeviceKeypair, Ed25519PublicKey, Ed25519Signature, IdentityProvider,
    PersonaId,
};
use insigne::DerivedKeyAttestation;
use serde::{Deserialize, Serialize};

/// The record version a binding is carried in. A version 1 record named its
/// key by a derived-key attestation and is refused.
pub const BINDING_VERSION: u8 = 2;

/// One of a pool's three device carriers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolCarrier {
    /// The public worker's Noise key, named in the device's contribution.
    Service,
    /// The operators' private control endpoint, named in a control peer.
    Control,
    /// The outgoing leg's Noise key toward a registered target.
    Outbound,
}

impl PoolCarrier {
    /// The device-key label: `gemot-relay-<pool hex>-<role>`, a plain name.
    pub fn label(self, pool: [u8; 32]) -> String {
        let role = match self {
            Self::Service => "service",
            Self::Control => "control",
            Self::Outbound => "outbound",
        };
        let id: String = pool.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("gemot-relay-{id}-{role}")
    }

    /// This device's carrier for `pool`, as `keys` hands it out.
    ///
    /// # Errors
    /// Whatever custody refused: locked, not granted, no device identity.
    pub fn keypair<D: DeviceKeyProvider + ?Sized>(
        self,
        keys: &D,
        persona: PersonaId,
        pool: [u8; 32],
    ) -> Result<DeviceKeypair, PoolError> {
        keys.device_carrier(persona, self.label(pool).as_bytes())
            .map_err(|_| PoolError::Unauthorized)
    }
}

/// The two kinds of binding; each signs under its own salt.
#[derive(Clone, Copy)]
pub(crate) enum BindingRole {
    Contribution,
    Control,
}

impl BindingRole {
    fn name(self) -> &'static [u8] {
        match self {
            Self::Contribution => b"contribution",
            Self::Control => b"control",
        }
    }
}

/// The salt a contribution's binding signs under, for one pool and enrollment.
pub fn contribution_binding_salt(pool: [u8; 32], device: [u8; 32]) -> Vec<u8> {
    [b"gemot/relay/contribution-binding/v2/".as_slice(), &pool, &device].concat()
}

/// The salt a control peer's binding signs under, for one pool and enrollment.
pub fn control_binding_salt(pool: [u8; 32], device: [u8; 32]) -> Vec<u8> {
    [b"gemot/relay/control-binding/v2/".as_slice(), &pool, &device].concat()
}

fn salt(role: BindingRole, pool: [u8; 32], device: [u8; 32]) -> Vec<u8> {
    match role {
        BindingRole::Contribution => contribution_binding_salt(pool, device),
        BindingRole::Control => control_binding_salt(pool, device),
    }
}

fn message(role: BindingRole, pool: [u8; 32], device: [u8; 32], carrier: [u8; 32]) -> Vec<u8> {
    [
        b"gemot/relay/carrier-binding/v2/".as_slice(),
        role.name(),
        b"/",
        &pool,
        &device,
        &carrier,
    ]
    .concat()
}

/// A persona key's signature over a pool, an enrollment and a carrier key,
/// made where the persona keeps the key. Its attestation names the persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierBinding {
    /// The signing key, attested by the persona under the role's salt.
    pub attestation: DerivedKeyAttestation,
    /// Its 64-byte signature over the role, pool, enrollment and carrier key.
    pub signature: Vec<u8>,
}

impl CarrierBinding {
    pub(crate) fn sign<I: IdentityProvider + ?Sized>(
        identity: &I,
        role: BindingRole,
        pool: [u8; 32],
        device: [u8; 32],
        carrier: [u8; 32],
    ) -> Result<Self, PoolError> {
        let salt = salt(role, pool, device);
        let attestation = identity
            .attest_derived_key(&salt)
            .map_err(|_| PoolError::Invalid)?;
        let (_, signature) = identity
            .sign_derived(&salt, &message(role, pool, device, carrier))
            .map_err(|_| PoolError::Invalid)?;
        Ok(Self {
            attestation,
            signature: signature.to_vec(),
        })
    }

    /// The persona whose key signed this binding of `carrier`.
    pub(crate) fn check(
        &self,
        role: BindingRole,
        pool: [u8; 32],
        device: [u8; 32],
        carrier: [u8; 32],
    ) -> Result<[u8; 32], PoolError> {
        let checked = self
            .attestation
            .check(&salt(role, pool, device))
            .map_err(|_| PoolError::Invalid)?;
        let signature: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| PoolError::Invalid)?;
        Ed25519PublicKey::from_bytes(checked.derived())
            .map_err(|_| PoolError::Invalid)?
            .verify(
                &message(role, pool, device, carrier),
                &Ed25519Signature::from_bytes(&signature),
            )
            .then_some(*checked.master())
            .ok_or(PoolError::Invalid)
    }
}
