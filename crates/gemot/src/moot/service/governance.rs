use super::*;

impl<B: Backend + Clone> Moot<B> {
    pub(super) async fn refresh_retention_authority(&self) -> Result<(), MootError> {
        let authority = self.governance.checkpoint_authority().await?;
        let history = self.governance.checkpoint_authority_history().await?;
        self.objects
            .set_retention_policy(Some(self.retention.resolve(authority, history)));
        Ok(())
    }

    pub async fn found(
        &self,
        founder_seed: [u8; 32],
        parent_constitution: Option<Digest>,
        divergence_point: Option<Digest>,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.governance
            .found(
                founder_seed,
                parent_constitution,
                divergence_point,
                rules,
                at_ms,
            )
            .await?;
        self.refresh_retention_authority().await?;
        self.snapshot().await
    }

    pub async fn found_as(
        &self,
        founder: &dyn stickleback::WriterKey,
        parent_constitution: Option<Digest>,
        divergence_point: Option<Digest>,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.governance
            .found_as(founder, parent_constitution, divergence_point, rules, at_ms)
            .await?;
        self.refresh_retention_authority().await?;
        self.snapshot().await
    }

    pub async fn amend_as(
        &self,
        actor: &dyn stickleback::WriterKey,
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.governance.amend_as(actor, rules, at_ms).await?;
        self.refresh_retention_authority().await?;
        self.snapshot().await
    }

    pub async fn issue_grant_as(
        &self,
        actor: &dyn stickleback::WriterKey,
        expected: &Digest,
        grant: crate::moot::constitution::CapabilityGrant,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.issue_grant_with_receipt(actor, expected, grant, at_ms)
            .await?;
        self.snapshot().await
    }

    pub async fn issue_grant_with_receipt(
        &self,
        actor: &dyn stickleback::WriterKey,
        expected: &Digest,
        grant: crate::moot::constitution::CapabilityGrant,
        at_ms: u64,
    ) -> Result<stickleback::Operation<crate::moot::constitution::ConstitutionExt>, MootError> {
        let operation = self
            .governance
            .author_grant(actor, expected, grant, at_ms)
            .await?;
        self.refresh_retention_authority().await?;
        Ok(operation)
    }

    pub async fn withdraw_grants_as(
        &self,
        actor: &dyn stickleback::WriterKey,
        expected: &Digest,
        subject: [u8; 32],
        path: &str,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.withdraw_grants_with_receipt(actor, expected, subject, path, at_ms)
            .await?;
        self.snapshot().await
    }

    pub async fn withdraw_grants_with_receipt(
        &self,
        actor: &dyn stickleback::WriterKey,
        expected: &Digest,
        subject: [u8; 32],
        path: &str,
        at_ms: u64,
    ) -> Result<stickleback::Operation<crate::moot::constitution::ConstitutionExt>, MootError> {
        let operation = self
            .governance
            .author_withdrawal(actor, expected, subject, path, at_ms)
            .await?;
        self.refresh_retention_authority().await?;
        Ok(operation)
    }

    pub async fn amend(
        &self,
        actor_seed: [u8; 32],
        rules: ConstitutionRules,
        at_ms: u64,
    ) -> Result<MootSnapshot, MootError> {
        self.governance.amend(actor_seed, rules, at_ms).await?;
        self.refresh_retention_authority().await?;
        self.snapshot().await
    }

    pub async fn authorize<P: MootAuthorizationProvider>(
        &self,
        provider: &P,
        request: &MootAuthorizationRequest,
    ) -> Result<GateDecision, MootError> {
        let policy = self.governance.snapshot().await?.rules.admission;
        let inputs = provider.inputs(request);
        Ok(authorize(
            &policy,
            inputs.capability_covers,
            &inputs.facts,
            request.at_ms,
        ))
    }

    pub async fn authorize_constitution_grant<P: MootAuthorizationProvider>(
        &self,
        provider: &P,
        request: &MootAuthorizationRequest,
    ) -> Result<GateDecision, MootError> {
        let governance = self.governance.snapshot().await?;
        let inputs = provider.inputs(request);
        let grant_covers =
            governance
                .rules
                .grant_covers(request.subject, &request.capability_path, request.at_ms);
        Ok(authorize(
            &governance.rules.admission,
            grant_covers && inputs.capability_covers,
            &inputs.facts,
            request.at_ms,
        ))
    }

    pub async fn delegations(&self) -> Result<MootDelegations, MootError> {
        let rules = self.governance.snapshot().await?.rules;
        Ok(self.delegations.delegations(&rules).await?)
    }

    pub async fn delegation_projections(
        &self,
        at_ms: u64,
    ) -> Result<Vec<MootDelegationProjection>, MootError> {
        let rules = self.governance.snapshot().await?.rules;
        Ok(self
            .delegations
            .delegations(&rules)
            .await?
            .projections(self.moot_id.0, &rules, at_ms))
    }

    pub async fn delegation_scope_key_epochs(&self) -> Result<Vec<MootScopeKeyEpoch>, MootError> {
        Ok(self.delegations().await?.scope_key_epochs())
    }

    pub async fn authorize_current_delegated<P: MootAuthorizationProvider>(
        &self,
        provider: &P,
        request: &MootAuthorizationRequest,
    ) -> Result<GateDecision, MootError> {
        let governance = self.governance.snapshot().await?;
        let delegations = self.delegations.delegations(&governance.rules).await?;
        self.authorize_delegated(&delegations, provider, request)
            .await
    }

    pub async fn authorize_current_capability<P: MootAuthorizationProvider>(
        &self,
        provider: &P,
        request: &MootAuthorizationRequest,
    ) -> Result<GateDecision, MootError> {
        let governance = self.governance.snapshot().await?;
        let delegations = self.delegations.delegations(&governance.rules).await?;
        let inputs = provider.inputs(request);
        let capability_covers =
            governance
                .rules
                .grant_covers(request.subject, &request.capability_path, request.at_ms)
                || delegations.covers(
                    self.moot_id.0,
                    &governance.rules,
                    request.subject,
                    &request.capability_path,
                    request.at_ms,
                );
        Ok(authorize(
            &governance.rules.admission,
            capability_covers && inputs.capability_covers,
            &inputs.facts,
            request.at_ms,
        ))
    }

    pub async fn authorize_delegated<P: MootAuthorizationProvider>(
        &self,
        delegations: &super::super::MootDelegations,
        provider: &P,
        request: &MootAuthorizationRequest,
    ) -> Result<GateDecision, MootError> {
        let governance = self.governance.snapshot().await?;
        let inputs = provider.inputs(request);
        let grant_covers = delegations.covers(
            self.moot_id.0,
            &governance.rules,
            request.subject,
            &request.capability_path,
            request.at_ms,
        );
        Ok(authorize(
            &governance.rules.admission,
            grant_covers && inputs.capability_covers,
            &inputs.facts,
            request.at_ms,
        ))
    }
}
