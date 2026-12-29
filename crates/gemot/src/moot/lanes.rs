use std::sync::{Arc, Mutex};

use muniment::Backend;
use murm_sync::{JoinedSpace, PeerSource, SpaceHost, SyncStatus};
use p2panda_core::Operation;
use stickleback::{JoinError, lane_id};

use super::MootGroupExt;
use super::directory::PresentationExt;
use super::constitution::ConstitutionExt;
use super::delegation::MootDelegationExt;
use super::flora::FloraExt;
use super::records::{MootExt, MootLogId};
use super::service::Moot;
use super::tulpa::TulpaExt;
use mien::StandingExt;

pub const GEMOT_DIRECTORY_LANE: &str = "gemot/directory/v1";
pub const GEMOT_CONSTITUTION_LANE: &str = "gemot/constitution/v1";
pub const GEMOT_DELEGATION_LANE: &str = "gemot/delegation/v1";
pub const GEMOT_MEMBERSHIP_LANE: &str = "gemot/membership/v1";
pub const GEMOT_RECORDS_LANE: &str = "gemot/records/v1";
pub const GEMOT_STANDING_LANE: &str = "gemot/standing/v1";
pub const GEMOT_TULPA_LANE: &str = "gemot/tulpa/v1";
pub const GEMOT_FLORA_LANE: &str = "gemot/flora/v1";

pub struct MootLanes {
    pub directory: JoinedSpace<PresentationExt>,
    pub constitution: JoinedSpace<ConstitutionExt>,
    pub delegation: JoinedSpace<MootDelegationExt>,
    pub membership: JoinedSpace<MootGroupExt>,
    pub records: JoinedSpace<MootExt>,
    pub standing: JoinedSpace<StandingExt>,
    pub tulpa: JoinedSpace<TulpaExt>,
    pub flora: JoinedSpace<FloraExt>,
}

impl MootLanes {
    pub fn sync_status(&self) -> [SyncStatus; 8] {
        [
            self.constitution.sync_status(),
            self.delegation.sync_status(),
            self.membership.sync_status(),
            self.records.sync_status(),
            self.standing.sync_status(),
            self.tulpa.sync_status(),
            self.flora.sync_status(),
            self.directory.sync_status(),
        ]
    }

    pub fn status_handles(&self) -> [Arc<Mutex<SyncStatus>>; 8] {
        [
            self.constitution.status_handle(),
            self.delegation.status_handle(),
            self.membership.status_handle(),
            self.records.status_handle(),
            self.standing.status_handle(),
            self.tulpa.status_handle(),
            self.flora.status_handle(),
            self.directory.status_handle(),
        ]
    }

    pub fn publish_constitution(
        &self,
        operation: Operation<ConstitutionExt>,
    ) -> Result<(), JoinError> {
        self.constitution.publish(operation)
    }

    pub fn publish_delegation(
        &self,
        operation: Operation<MootDelegationExt>,
    ) -> Result<(), JoinError> {
        self.delegation.publish(operation)
    }

    pub fn publish_membership(&self, operation: Operation<MootGroupExt>) -> Result<(), JoinError> {
        self.membership.publish(operation)
    }

    pub fn publish_records(&self, operation: Operation<MootExt>) -> Result<(), JoinError> {
        self.records.publish(operation)
    }

    pub fn publish_standing(&self, operation: Operation<StandingExt>) -> Result<(), JoinError> {
        self.standing.publish(operation)
    }

    pub fn publish_tulpa(&self, operation: Operation<TulpaExt>) -> Result<(), JoinError> {
        self.tulpa.publish(operation)
    }

    pub fn publish_flora(&self, operation: Operation<FloraExt>) -> Result<(), JoinError> {
        self.flora.publish(operation)
    }
}

impl<B: Backend + Clone + Send + Sync + 'static> Moot<B> {
    pub async fn join_lanes(
        &self,
        host: &SpaceHost,
        peers: &impl PeerSource,
    ) -> Result<MootLanes, JoinError> {
        let moot = self.moot_id().0;

        let directory = self.machine_directory().clone();
        let waiting = self.membership_store().clone();
        let records = self.object_store().clone();
        let directory = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_DIRECTORY_LANE, moot),
            directory.sync_store(),
            moot,
            move |operation: Operation<PresentationExt>| {
                let held = directory.clone();
                let waiting = waiting.clone();
                let records = records.clone();
                async move {
                    let added = matches!(held.accept(&operation).await, Ok(true));
                    if added {
                        // On a storage failure the next materialization also retries.
                        let _ = waiting.reconsider().await;
                        let _ = records.reconsider(moot).await;
                    }
                    added
                }
            },
        ).await?;

        let governance = self.governance().clone();
        let constitution = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_CONSTITUTION_LANE, moot),
            self.governance().sync_store(),
            moot,
            move |operation: Operation<ConstitutionExt>| {
                let governance = governance.clone();
                async move { matches!(governance.accept(&operation).await, Ok(true)) }
            },
        )
        .await?;

        let delegations = self.delegation_store().clone();
        let delegation = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_DELEGATION_LANE, moot),
            self.delegation_store().sync_store(),
            moot,
            move |operation: Operation<MootDelegationExt>| {
                let store = delegations.clone();
                async move { matches!(store.accept(&operation).await, Ok(true)) }
            },
        )
        .await?;

        let members = self.membership_store().clone();
        let membership = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_MEMBERSHIP_LANE, moot),
            self.membership_store().sync_store(),
            moot,
            move |operation: Operation<MootGroupExt>| {
                let store = members.clone();
                async move { matches!(store.accept(&operation).await, Ok(true)) }
            },
        )
        .await?;

        let objects = self.object_store().clone();
        let records = JoinedSpace::join::<_, MootLogId, _, _>(
            host,
            peers,
            lane_id(GEMOT_RECORDS_LANE, moot),
            self.object_store().sync_store(),
            moot,
            move |operation: Operation<MootExt>| {
                let store = objects.clone();
                async move { matches!(store.accept(moot, &operation).await, Ok(true)) }
            },
        )
        .await?;

        let standing_store = self.standing_store().clone();
        let standing = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_STANDING_LANE, moot),
            self.standing_store().sync_store(),
            moot,
            move |operation: Operation<StandingExt>| {
                let store = standing_store.clone();
                async move { matches!(store.accept(moot, &operation).await, Ok(true)) }
            },
        )
        .await?;

        let tulpa_store = self.tulpa_store().clone();
        let tulpa = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_TULPA_LANE, moot),
            self.tulpa_store().sync_store(),
            moot,
            move |operation: Operation<TulpaExt>| {
                let store = tulpa_store.clone();
                async move { matches!(store.accept(moot, &operation).await, Ok(true)) }
            },
        )
        .await?;

        let flora_store = self.flora_store().clone();
        let flora = JoinedSpace::join::<_, u64, _, _>(
            host,
            peers,
            lane_id(GEMOT_FLORA_LANE, moot),
            self.flora_store().sync_store(),
            moot,
            move |operation: Operation<FloraExt>| {
                let store = flora_store.clone();
                async move { matches!(store.accept(moot, &operation).await, Ok(true)) }
            },
        )
        .await?;

        Ok(MootLanes {
            directory,
            constitution,
            delegation,
            membership,
            records,
            standing,
            tulpa,
            flora,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_publish_set_names_every_lane_at_its_own_extension() {
        let _: fn(&MootLanes, Operation<ConstitutionExt>) -> Result<(), JoinError> =
            MootLanes::publish_constitution;
        let _: fn(&MootLanes, Operation<MootDelegationExt>) -> Result<(), JoinError> =
            MootLanes::publish_delegation;
        let _: fn(&MootLanes, Operation<MootGroupExt>) -> Result<(), JoinError> =
            MootLanes::publish_membership;
        let _: fn(&MootLanes, Operation<MootExt>) -> Result<(), JoinError> =
            MootLanes::publish_records;
        let _: fn(&MootLanes, Operation<StandingExt>) -> Result<(), JoinError> =
            MootLanes::publish_standing;
        let _: fn(&MootLanes, Operation<TulpaExt>) -> Result<(), JoinError> =
            MootLanes::publish_tulpa;
        let _: fn(&MootLanes, Operation<FloraExt>) -> Result<(), JoinError> =
            MootLanes::publish_flora;
    }
}
