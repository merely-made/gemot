// Copyright 2026 Mark Alan Boykin
// SPDX-License-Identifier: MPL-2.0

//! Bounded relay runner: `relay-pool check|custody-check|run <private-config.json>`.
//! `check` validates structural configuration without opening custody, stores or networks.
//! `custody-check` asks custody for the pool's device carriers and the group
//! secret and reads its sealed group record, then drops them without opening
//! relay transports or stores.
//! `run` uses an existing Djinn grant, founded Moot, encrypted pool records and
//! sealed GroupSession record. Provision these through their existing owners.
//! It generates no root identity and exports no client offer. Its create-new
//! bootstrap file is OPERATOR-PRIVATE: it includes direct control locators and
//! the owner's control binding, version 2. Public route/independent-host
//! qualification is separate.
//!
//! Run: `cargo run -p gemot --example relay-pool --features relay-pool-runner --
//! run <config>`. Configuration is the deny-unknown-fields schema in
//! `relay-pool/config.rs` (version 2); all timing/resource settings are
//! explicit. The worker's service, control and outbound keys are this
//! device's carriers under `gemot-relay-<pool hex>-service|control|outbound`,
//! one set per pool and unlisted (dramatis persona document D108). Each
//! outgoing hello is signed in custody under Notochord's session signer, so a
//! recipient admits the outgoing leg with `BoundChannelApplicationProof`: the
//! leg's Noise key is a device carrier, not the subject's.
//!
//! Operator receiving order:
//! 1. Have the existing owners provision the founded Moot, current authority
//!    checkpoint, encrypted pool records and this operator's GroupSession.
//!    Seal the session's `to_bytes()` as a `Vec<u8>` application record with
//!    Personae SealedRecordStorage and the configured group-sealing secret.
//!    The device's contribution names its service carrier, which only this
//!    device's custody makes, bound by `PoolContribution::bind`.
//!    The session's group ID and persona root must match this configuration and
//!    the custody persona. Use separate private directories for each operator.
//! 2. In Djinn's existing application admission UI/configuration, review the
//!    declaration and grant only the required custody operations and salts.
//!    The declaration states a request; the owner's grant permits it. The
//!    runner neither grants itself access nor switches/unlocks a persona.
//! 3. Run `check <config>`, then `custody-check <config>`. The latter contacts
//!    the configured resident, asks for the carriers and reads the sealed group.
//!    It requires authoritative custodian epoch evidence and a fresh status
//!    check. It creates no Moot/pool state, bootstrap, control or I2P session.
//!    Its success is a point-in-time receiving check, not lock-delivery proof.
//! 4. Run `run <config>` using fresh bootstrap/stop paths. In the trial, lock
//!    custody, withdraw authority, expire offers and stop the provider; retain
//!    counter/refusal/cleanup summaries, with keys and identifying paths private.
//!    Reconnect with owner-verified state; check never renews authority.
//!
//! Declare and grant what `relay-pool/declaration.json` asks for: the
//! `custody` route; operations `status`, `watch_lock`, `release`, `attest`,
//! `sign` and `device_carrier_key`; under `secrets`, the configured
//! group-sealing salt alone (released bytes, never signed with); under `acts`,
//! `gemot/relay/control-binding/v2/` + binary pool ID + binary device ID and
//! Notochord's session signer (signed in custody, never released); and the
//! device labels `gemot-relay-`. A narrower label grant names one pool:
//! `gemot-relay-<pool hex>-`. Ostiary represents the binary-suffix salt with
//! its UTF-8 prefix pattern, and a prefix grant reaches its full namespace:
//! choose that scope deliberately in existing admission. The group salt
//! must not begin `gemot/relay/` or equal the session signer.
//! Custody-check prints only stage results, without roots, locators or secrets.
//! Independent operators/machines/uplinks, a third requester/recipient router
//! and public I2P fault/refusal checks remain deployment qualification gates.
//!
//! Single-operator router preparation is separate from that custody receiving:
//! `python -B scripts/relay_fleet.py <private-manifest.json> --report <new-report.json>
//! --stage-routers` stages owner-marked configs through strict SSH aliases.
//! Omit `--stage-routers` for a read-only check. The manifest names one local
//! endpoint host and two remote router hosts, distinct loopback forwarding
//! ports, private runtime/binary paths and stable Cargo target/build paths.
//! Reports include the exact provider, forward and ignored-test commands.
//! Preparation never starts a router, changes custody or provisions group keys.
//! The three-router fixture uses existing synthetic authority and keeps every
//! application worker on the controller; it is not a distributed-worker or
//! live-custody receipt. Confirm private provider ownership/configuration and
//! the manifest's aggregate P3a budget before running its public-I2P command.
//! `scripts/relay_fleet_run.py` executes the prepared router fixture with
//! heartbeat/deadline/disk guards and stops only its owned providers/forwards.

#[path = "relay-pool/config.rs"]
mod config;
#[path = "relay-pool/custody.rs"]
mod custody;
#[path = "relay-pool/run.rs"]
mod run;
#[cfg(test)]
#[path = "relay-pool/tests.rs"]
mod tests;

fn main() -> std::process::ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = (|| {
        if args.len() != 2 {
            return Err("usage: relay-pool check|custody-check|run <private-config.json>");
        }
        let config = config::Config::load(std::path::Path::new(&args[1]))?;
        match args[0].to_str() {
            Some("check") => {
                println!("{{\"configuration\":\"checked\",\"qualification\":\"not-run\"}}");
                Ok(())
            }
            Some("custody-check") => custody::check(&config),
            Some("run") => run::run(config),
            _ => Err("usage: relay-pool check|custody-check|run <private-config.json>"),
        }
    })();
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(stage) => {
            eprintln!("relay-pool: {stage}");
            std::process::ExitCode::FAILURE
        }
    }
}
