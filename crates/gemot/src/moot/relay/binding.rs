use super::PoolError;
use identity::{
    DeviceKeyProvider, DeviceKeypair, Ed25519PublicKey, Ed25519Signature, IdentityProvider,
    PersonaId,
};
use insigne::DerivedKeyAttestation;
use serde::{Deserialize, Serialize};

pub const BINDING_VERSION: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolCarrier {
    Service,
    Control,
    Outbound,
}

impl PoolCarrier {
    pub fn label(self, pool: [u8; 32]) -> String {
        let role = match self {
            Self::Service => "service",
            Self::Control => "control",
            Self::Outbound => "outbound",
        };
        let id: String = pool.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("gemot-relay-{id}-{role}")
    }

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

pub fn contribution_binding_salt(pool: [u8; 32], device: [u8; 32]) -> Vec<u8> {
    [b"gemot/relay/contribution-binding/v2/".as_slice(), &pool, &device].concat()
}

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierBinding {
    pub attestation: DerivedKeyAttestation,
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
