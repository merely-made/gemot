use servitor::cap::{Cap, Mode};
use servitor::{AuthorityProvider, Subject, cap_path};

use super::constitution::ConstitutionRules;
use super::delegation::MootDelegations;
use super::service::{
    MootAuthorizationInputs, MootAuthorizationProvider, MootAuthorizationRequest,
};

pub struct TypedMootAuthorization<'a, M: MootAuthorizationProvider> {
    pub membership: &'a M,
    pub delegations: &'a MootDelegations,
    pub rules: &'a ConstitutionRules,
    pub moot_id: [u8; 32],
}

impl<M: MootAuthorizationProvider> MootAuthorizationProvider for TypedMootAuthorization<'_, M> {
    fn inputs(&self, request: &MootAuthorizationRequest) -> MootAuthorizationInputs {
        let membership = self.membership.inputs(request);
        let capability_covers = Cap::parse(&request.capability_path)
            .ok()
            .is_some_and(|cap| {
                self.delegations.covers(
                    self.moot_id,
                    self.rules,
                    request.subject,
                    &cap_path(&cap),
                    request.at_ms,
                )
            });
        MootAuthorizationInputs {
            capability_covers,
            facts: membership.facts,
        }
    }
}

pub struct MootAuthority<'a> {
    pub delegations: &'a MootDelegations,
    pub rules: &'a ConstitutionRules,
    pub moot_id: [u8; 32],
    pub now_ms: u64,
}

impl AuthorityProvider for MootAuthority<'_> {
    fn covers(&self, subject: Subject, needed: &Cap, mode: Mode) -> bool {
        if matches!(mode, Mode::Delegate) {
            return false;
        }
        let path = cap_path(needed);
        self.rules.grant_covers(subject.0, &path, self.now_ms)
            || self
                .delegations
                .covers(self.moot_id, self.rules, subject.0, &path, self.now_ms)
    }
}

#[cfg(test)]
#[path = "typed_authorization/tests.rs"]
mod tests;
