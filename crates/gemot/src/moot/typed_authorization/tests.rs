use super::*;
use crate::moot::constitution::CapabilityGrant;
use crate::moot::delegation::{MOOT_ACT_ACTION, MOOT_DELEGATION_DOMAIN};
use identity::delegation::Issue;
use identity::{IdentityProvider, InMemoryProvider};
use insigne::delegation::{
    CapabilityScope, DelegationCertificate, DelegationId, DelegationParent, DelegationRevocation,
    SignedDelegationCertificate, SignedDelegationRevocation,
};
use mien::gate::StandingFacts;
use periplus::{Container, EditSpec, GraphLog, Relation};
use servitor::cap::ScopePath;
use servitor::{Gate, GateError};

const MOOT: [u8; 32] = [9; 32];
const ROOT_GRANT: [u8; 32] = [7; 32];

struct MemberOnly;

impl MootAuthorizationProvider for MemberOnly {
    fn inputs(&self, _request: &MootAuthorizationRequest) -> MootAuthorizationInputs {
        MootAuthorizationInputs {
            capability_covers: false,
            facts: StandingFacts {
                is_member: true,
                ..Default::default()
            },
        }
    }
}

fn typed_moot(
    holder: &InMemoryProvider,
    member: &InMemoryProvider,
) -> (MootDelegations, ConstitutionRules) {
    let (delegations, rules, _) = typed_moot_for(holder, member, &Cap::power("curate").unwrap());
    (delegations, rules)
}

fn typed_moot_for(
    holder: &InMemoryProvider,
    member: &InMemoryProvider,
    power: &Cap,
) -> (MootDelegations, ConstitutionRules, DelegationId) {
    let mut rules = ConstitutionRules::founder_only(holder.master_public_key().to_bytes());
    rules.grant(CapabilityGrant {
        id: ROOT_GRANT,
        subject: holder.master_public_key().to_bytes(),
        path_prefix: cap_path(power),
        not_before_ms: 10,
        expires_at_ms: Some(1_000),
        delegation_depth: 3,
    });
    let certificate = DelegationCertificate::new(
        DelegationParent::Root(ROOT_GRANT),
        holder.master_public_key().to_bytes(),
        member.master_public_key().to_bytes(),
        CapabilityScope {
            domain: MOOT_DELEGATION_DOMAIN.into(),
            resource: MOOT.to_vec(),
            path_prefix: cap_path(power),
            actions: [MOOT_ACT_ACTION.to_string()].into_iter().collect(),
        },
        15,
        20,
        Some(900),
        0,
        [3; 32],
    );
    let signed = SignedDelegationCertificate::issue(holder, certificate).unwrap();
    let id = signed.certificate.id();
    let mut delegations = MootDelegations::new();
    delegations
        .accept_certificate(MOOT, &rules, signed)
        .unwrap();
    (delegations, rules, id)
}

fn request(subject: [u8; 32], capability: &str) -> MootAuthorizationRequest {
    MootAuthorizationRequest {
        subject,
        capability_path: capability.to_string(),
        at_ms: 500,
    }
}

#[test]
fn direct_constitutional_grant_answers_the_servitor_authority() {
    let holder = InMemoryProvider::from_seed([0x61; 32]);
    let subject = holder.master_public_key().to_bytes();
    let capability = crate::moot::records::fauna_cap();
    let mut rules = ConstitutionRules::founder_only(subject);
    rules.grant(CapabilityGrant {
        id: ROOT_GRANT,
        subject,
        path_prefix: cap_path(&capability),
        not_before_ms: 10,
        expires_at_ms: Some(1_000),
        delegation_depth: 0,
    });
    let delegations = MootDelegations::new();
    let authority = MootAuthority {
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
        now_ms: 500,
    };

    assert!(authority.covers(Subject::new(subject), &capability, Mode::Write));
}

#[test]
fn a_typed_request_is_answered_from_the_delegation_chain() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let member = InMemoryProvider::from_seed([2; 32]);
    let (delegations, rules) = typed_moot(&holder, &member);
    let provider = TypedMootAuthorization {
        membership: &MemberOnly,
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
    };

    let inputs = provider.inputs(&request(
        member.master_public_key().to_bytes(),
        "power:curate",
    ));
    assert!(inputs.capability_covers, "the delegated power covers");
    assert!(inputs.facts.is_member, "membership facts pass through");

    let undelegated = provider.inputs(&request(
        holder.master_public_key().to_bytes(),
        "power:curate",
    ));
    assert!(
        !undelegated.capability_covers,
        "even the grant HOLDER does not cover without a certificate to the subject"
    );
}

#[test]
fn powers_stay_closed_and_vocabularies_never_cross() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let member = InMemoryProvider::from_seed([2; 32]);
    let (delegations, rules) = typed_moot(&holder, &member);
    let provider = TypedMootAuthorization {
        membership: &MemberOnly,
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
    };
    let subject = member.master_public_key().to_bytes();

    assert!(
        !provider
            .inputs(&request(subject, "power:curate-admin"))
            .capability_covers,
        "a longer power name is a different power (the F1 hazard, dead at the moot tier too)"
    );
    assert!(
        !provider
            .inputs(&request(subject, "curate"))
            .capability_covers,
        "a bare string is the scope it always was, never accidentally the power"
    );
    assert!(
        !provider
            .inputs(&request(subject, "scope:curate"))
            .capability_covers,
        "a scope spelled like the power is not the power"
    );
}

#[test]
fn facet_namespaces_use_the_shared_order_at_the_moot_tier() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let member = InMemoryProvider::from_seed([2; 32]);
    let (delegations, rules, _) = typed_moot_for(&holder, &member, &Cap::facet("web.").unwrap());
    let provider = TypedMootAuthorization {
        membership: &MemberOnly,
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
    };
    let subject = member.master_public_key().to_bytes();

    assert!(
        provider
            .inputs(&request(subject, "facet:web.viewer"))
            .capability_covers,
        "the web namespace covers one of its facets"
    );
    assert!(
        !provider
            .inputs(&request(subject, "facet:website.viewer"))
            .capability_covers,
        "dot segments, not raw string prefixes, define containment"
    );
    assert!(
        !provider
            .inputs(&request(subject, "facet:denizen.binding"))
            .capability_covers,
        "a different facet family is outside the grant"
    );
}

#[test]
fn expiry_rides_the_certificate_not_the_seam() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let member = InMemoryProvider::from_seed([2; 32]);
    let (delegations, rules) = typed_moot(&holder, &member);
    let provider = TypedMootAuthorization {
        membership: &MemberOnly,
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
    };
    let subject = member.master_public_key().to_bytes();

    let mut late = request(subject, "power:curate");
    late.at_ms = 950;
    assert!(
        !provider.inputs(&late).capability_covers,
        "the certificate's own expiry decides, with no seam-side state"
    );
}

#[test]
fn a_moot_peer_petitions_a_shared_graph_through_the_same_gate() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let peer = InMemoryProvider::from_seed([2; 32]);
    let shared = Cap::scope("shared").unwrap();
    let (delegations, rules, _) = typed_moot_for(&holder, &peer, &shared);
    let authority = MootAuthority {
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
        now_ms: 500,
    };
    let peer_subject = Subject::new(peer.master_public_key().to_bytes());
    let gate = Gate::new();
    let mut graph = GraphLog::<Container, Relation>::new();
    let claimed = ScopePath::parse("shared").unwrap();

    let revision = graph.revision();
    let committed = gate
        .petition(
            &authority,
            &mut graph,
            peer_subject,
            &claimed,
            revision,
            vec![EditSpec::InsertNode(Container::new("shared/note"))],
        )
        .expect("a delegated peer's in-scope petition commits");
    let entry = &graph.log().entries()[committed.batch.0 as usize];
    assert_eq!(
        entry.author,
        peer_subject.to_author(),
        "attributed to the peer"
    );
    assert_eq!(graph.graph().node_count(), 1);

    let revision = graph.revision();
    let err = gate
        .petition(
            &authority,
            &mut graph,
            peer_subject,
            &claimed,
            revision,
            vec![EditSpec::InsertNode(Container::new("private/secret"))],
        )
        .unwrap_err();
    assert!(matches!(err, GateError::OutOfScope { .. }), "{err:?}");

    let stranger = Subject::new(
        InMemoryProvider::from_seed([9; 32])
            .master_public_key()
            .to_bytes(),
    );
    let revision = graph.revision();
    let err = gate
        .petition(
            &authority,
            &mut graph,
            stranger,
            &claimed,
            revision,
            vec![EditSpec::InsertNode(Container::new("shared/intrusion"))],
        )
        .unwrap_err();
    assert!(matches!(err, GateError::Unauthorized { .. }), "{err:?}");
    assert_eq!(graph.graph().node_count(), 1, "nothing else applied");
}

#[test]
fn revoking_the_moot_certificate_stops_the_peer_at_the_gate() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let peer = InMemoryProvider::from_seed([2; 32]);
    let shared = Cap::scope("shared").unwrap();
    let (mut delegations, rules, certificate) = typed_moot_for(&holder, &peer, &shared);
    let peer_subject = Subject::new(peer.master_public_key().to_bytes());
    let gate = Gate::new();
    let mut graph = GraphLog::<Container, Relation>::new();
    let claimed = ScopePath::parse("shared").unwrap();

    let revocation = DelegationRevocation::new(
        certificate,
        holder.master_public_key().to_bytes(),
        CapabilityScope {
            domain: MOOT_DELEGATION_DOMAIN.into(),
            resource: MOOT.to_vec(),
            path_prefix: cap_path(&shared),
            actions: [MOOT_ACT_ACTION.to_string()].into_iter().collect(),
        },
        400,
        [5; 32],
    );
    delegations
        .accept_revocation(SignedDelegationRevocation::issue(&holder, revocation).unwrap())
        .unwrap();

    let authority = MootAuthority {
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
        now_ms: 500,
    };
    let revision = graph.revision();
    let err = gate
        .petition(
            &authority,
            &mut graph,
            peer_subject,
            &claimed,
            revision,
            vec![EditSpec::InsertNode(Container::new("shared/after"))],
        )
        .unwrap_err();
    assert!(matches!(err, GateError::Unauthorized { .. }), "{err:?}");
    assert_eq!(
        graph.graph().node_count(),
        0,
        "nothing applied after revocation"
    );
}

#[test]
fn delegate_mode_fails_closed_rather_than_approximating_act() {
    let holder = InMemoryProvider::from_seed([1; 32]);
    let peer = InMemoryProvider::from_seed([2; 32]);
    let shared = Cap::scope("shared").unwrap();
    let (delegations, rules, _) = typed_moot_for(&holder, &peer, &shared);
    let authority = MootAuthority {
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
        now_ms: 500,
    };
    let peer_subject = Subject::new(peer.master_public_key().to_bytes());
    assert!(authority.covers(peer_subject, &shared, Mode::Write));
    assert!(
        authority.covers(peer_subject, &shared, Mode::Read),
        "act implies read"
    );
    assert!(!authority.covers(peer_subject, &shared, Mode::Delegate));
}

#[test]
fn the_authorized_commons_filters_shares_by_capability() {
    use crate::moot::records::{FaunaEntry, MootRoster};

    let holder = InMemoryProvider::from_seed([1; 32]);
    let sharer = InMemoryProvider::from_seed([2; 32]);
    let stranger = InMemoryProvider::from_seed([3; 32]);
    let (delegations, rules, _) =
        typed_moot_for(&holder, &sharer, &crate::moot::records::fauna_cap());

    let mut roster = MootRoster::default();
    let entry = |who: &InMemoryProvider, title: &str, tag: u8| FaunaEntry {
        manifest_id: [tag; 32],
        schema_id: "mere.pack/v1".into(),
        title: title.into(),
        shared_by: who.master_public_key().to_bytes(),
        at_ms: 100,
        op_hash: [tag; 32],
    };
    roster.fauna.push(entry(&sharer, "granted", 1));
    roster.fauna.push(entry(&stranger, "ungranted", 2));

    let authority = MootAuthority {
        delegations: &delegations,
        rules: &rules,
        moot_id: MOOT,
        now_ms: 500,
    };
    let authorized = roster.authorized_fauna(&authority);
    assert_eq!(authorized.len(), 1, "only the delegated share counts");
    assert_eq!(authorized[0].title, "granted");
    assert_eq!(
        roster.fauna.len(),
        2,
        "the unfiltered record keeps both, so a surface can show the other as pending"
    );
}

#[test]
fn revoking_a_sharer_withdraws_their_contribution_without_touching_storage() {
    use crate::moot::records::{FaunaEntry, MootRoster};

    let holder = InMemoryProvider::from_seed([1; 32]);
    let sharer = InMemoryProvider::from_seed([2; 32]);
    let fauna = crate::moot::records::fauna_cap();
    let (mut delegations, rules, certificate) = typed_moot_for(&holder, &sharer, &fauna);

    let mut roster = MootRoster::default();
    roster.fauna.push(FaunaEntry {
        manifest_id: [1; 32],
        schema_id: "mere.pack/v1".into(),
        title: "contribution".into(),
        shared_by: sharer.master_public_key().to_bytes(),
        at_ms: 100,
        op_hash: [1; 32],
    });

    let visible = |delegations: &MootDelegations| {
        roster
            .authorized_fauna(&MootAuthority {
                delegations,
                rules: &rules,
                moot_id: MOOT,
                now_ms: 500,
            })
            .len()
    };
    assert_eq!(
        visible(&delegations),
        1,
        "visible while the certificate stands"
    );

    let revocation = DelegationRevocation::new(
        certificate,
        holder.master_public_key().to_bytes(),
        CapabilityScope {
            domain: MOOT_DELEGATION_DOMAIN.into(),
            resource: MOOT.to_vec(),
            path_prefix: cap_path(&fauna),
            actions: [MOOT_ACT_ACTION.to_string()].into_iter().collect(),
        },
        400,
        [5; 32],
    );
    delegations
        .accept_revocation(SignedDelegationRevocation::issue(&holder, revocation).unwrap())
        .unwrap();

    assert_eq!(
        visible(&delegations),
        0,
        "withdrawn from the commons on revocation"
    );
    assert_eq!(
        roster.fauna.len(),
        1,
        "and the stored record is untouched: authority decided, not the log"
    );
}
