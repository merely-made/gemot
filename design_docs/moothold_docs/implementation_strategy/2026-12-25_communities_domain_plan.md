# The communities a person belongs to

**Status · 2026-12-25:** written. Both applications have still to be looked at while running.

Gemot's row of the domain adoption plan (`mere/design_docs/mere_docs/implementation_strategy/2026-11-05_domain_adoption_plan.md`): "the person's slice only", which is roles, standing and membership references. A Moot's own records are communal and stay in its own lanes. Mark accepted the recommendations on 2026-12-23, this slice among them.

Today an application knows a community only from the folder of the session that opened it (`turnstone/src/session/save_place_binding.rs`). On a second device the person has no sign that they belong to it.

## The model

**Reading, not ruled:** the domain's name, `communities`, and the record shapes.

One mere for each persona, in Djinn. A persona's communities are never listed in another persona's.

| Record | Holds | When two devices changed it |
|---|---|---|
| `community/<moot>` | whether the person joined or left, and when, with the founder's key once an application that knows it has listed the community | the later decision, with the founder's key if either has it |
| `seen/<moot>` | the community's name, the person's standing, access and roles, as a device last read them from the Moot's signed records | the later reading |
| `place/<moot>` | the ids of the shared graph and conversation, and the default channel | one of the two, the same on every device |

- **It is a list, and grants nothing.** Access is still decided from the Moot's signed operations on the device that acts. `seen` is for showing.
- **Stays on each device:** group keys, the Moot's lanes and caches, relay and pool state, and rendezvous tickets, which are other people's network addresses and expire.
- **A second device needs an invitation.** It has no group key, so the list shows the community as not open there. The invitation is the usual one, from someone who may manage the community, and the person's root is a member already, so it adds only the device's key (`turnstone/src/place/worker/admit_member.rs`).
- **Leaving travels.** Another device that has the community open shows that the person left it, and when. It closes nothing by itself and keeps its history.
- **Taking a community off the list** removes its three records everywhere. A device that still has it open does not put it back; joining again does.

## Phases

### G1. Records and rules
`crates/community-records`: the records, their merge, and rules that go by record.
- Done when: the records pass `mere-records`' check both ways over random saves, and two devices' changes merge the same in either order.

### G2. The validator
`graphshell/host/ports/community-list/authority-guest`, with causal history, so that Djinn syncs the domain.
- Done when: the guest builds, and Djinn accepts and refuses the same records as the library.

### G3. Turnstone
Founding, joining and leaving a place write `community` and `place`; an open place writes `seen` when its standing, name or access changes, and not on every refresh. Places already open are listed the next time they open. The list is shown beside the place's own controls, with those not open here marked.
- Done when: a place joined on one device is listed on a second, with its standing; leaving it on one shows on the other; with Djinn closed, places work as they do now, and what happened is sent when it returns.

### G4. Isocosm
A campaign that recognises players through a Moot (`isocosm/crates/isonetry/src/campaign_moot.rs`) lists that Moot the same way, through the same library as Turnstone: `graphshell/host/ports/community-list` keeps what an application learned until Djinn has it, and puts it on the list. It is in Graphshell because Graphshell already depends on Gemot, and `house cycles` refuses the reverse. The host lists it (`isocosm-genet/src/campaign_communities.rs`), if the Moot's own list of members has the person. A guest has no campaign rule, so it lists nothing.
- Done when: the same Moot opened by both applications is listed once.

## Open

- Whether a person's own device could let in another without the community's founder or a manager. It would change who may add a key to a group, so it is a choice for Mark and not part of this plan.

## Findings

- 2026-12-25. A place's name and standing are read from the Moot's records on each open (`turnstone/src/place/worker/local_standing.rs`); the session folder keeps only the binding, the rendezvous tickets and a marker once the person has left.

## Progress

- 2026-12-25. G1 written, with six tests.
- 2026-12-25. G2 done: an embedded Djinn with the guest approved keeps the list and refuses a name of two lines (`community-list`, `src/tests/djinn.rs`). G3 written: Turnstone keeps the list and shows it in its places panel, with tests over two devices, with Djinn closed, and over the drawn panel. G4 written: `community-list` has a test in which two applications open one Moot and list it once, and Isocosm's suite passes with it. Open: a look at both applications running.
