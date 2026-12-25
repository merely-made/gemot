use mere_records::changes::judged_over;
use mere_records::keyed::Merging;
use serde_json::json;

use super::*;

fn community(id: u8, chosen: Chosen, at_ms: u64) -> Belonging {
    Belonging {
        moot: Moot([id; 32]),
        community: Community {
            founder: Some([0xf0; 32]),
            chosen,
            at_ms,
        },
        seen: Some(Seen {
            name: format!("Community {id}"),
            standing: Standing::Member {
                access: Some(Access::Write),
            },
            roles: vec!["archivist".into(), "host".into()],
            at_ms,
        }),
        place: Some(Place {
            root: [id + 1; 32],
            chat: [id + 2; 32],
            default_channel: "general".into(),
        }),
    }
}

fn records(all: &[Belonging]) -> Records {
    let mut records = Records::default();
    for one in all {
        one.put(&mut records).unwrap();
    }
    records
}

fn merged(shared: &Records, ours: &Records, theirs: &Records) -> Records {
    let one = Communities
        .merge(std::slice::from_ref(shared), ours, theirs)
        .unwrap();
    let other = Communities
        .merge(std::slice::from_ref(shared), theirs, ours)
        .unwrap();
    assert_eq!(one, other);
    validate(&one).unwrap();
    one
}

#[test]
fn communities_are_kept_and_read_back() {
    let all = [
        community(1, Chosen::Joined, 5),
        community(9, Chosen::Left, 7),
    ];
    let records = records(&all);
    let mut graph = mere_test_surface::Surface::default();
    write(&mut graph, &records).unwrap();
    assert_eq!(listed(&read(&graph).unwrap()).unwrap(), all);
}

#[test]
fn leaving_on_one_device_stands_against_an_older_reading_on_another() {
    let shared = records(&[community(1, Chosen::Joined, 5)]);
    let mut here = community(1, Chosen::Joined, 5);
    here.community.chosen = Chosen::Left;
    here.community.at_ms = 8;
    let mut there = community(1, Chosen::Joined, 5);
    let seen = there.seen.as_mut().unwrap();
    (seen.standing, seen.at_ms) = (Standing::GrantRevoked, 9);
    let merged = merged(
        &shared,
        &records(&[here.clone()]),
        &records(&[there.clone()]),
    );
    let [one] = listed(&merged).unwrap().try_into().unwrap();
    assert_eq!((one.community, one.seen), (here.community, there.seen));
}

#[test]
fn two_devices_that_join_the_same_community_apart_have_it_once() {
    let (here, there) = (
        community(1, Chosen::Joined, 5),
        community(1, Chosen::Joined, 6),
    );
    let merged = merged(
        &Records::default(),
        &records(&[here]),
        &records(&[there.clone()]),
    );
    assert_eq!(listed(&merged).unwrap(), [there]);
}

#[test]
fn a_founder_known_on_one_side_is_kept() {
    let here = community(1, Chosen::Joined, 5);
    let mut there = community(1, Chosen::Joined, 6);
    there.community.founder = None;
    let merged = merged(
        &Records::default(),
        &records(&[here.clone()]),
        &records(&[there]),
    );
    let [one] = listed(&merged).unwrap().try_into().unwrap();
    assert_eq!(one.community.founder, here.community.founder);
    assert_eq!(one.community.at_ms, 6);
}

#[test]
fn a_community_taken_off_the_list_takes_its_readings_along() {
    let shared = records(&[community(1, Chosen::Joined, 5)]);
    let mut read_again = community(1, Chosen::Joined, 5);
    read_again.seen.as_mut().unwrap().at_ms = 9;
    let merged = merged(&shared, &Records::default(), &records(&[read_again]));
    assert_eq!(merged, Records::default());
}

#[test]
fn what_is_not_a_community_is_refused() {
    let good = records(&[community(1, Chosen::Joined, 5)]);
    let id = hex::encode([1; 32]);
    let with = |key: String, body: Value| {
        let mut records = good.clone();
        records.0.insert(key, body);
        validate(&records)
    };
    let seen = |name: &str, roles: Value| json!({"name": name, "standing": {"is": "member", "access": "read"}, "roles": roles, "at_ms": 1});
    assert_eq!(
        with(format!("seen/{id}"), seen("Moot", json!(["a", "b"]))),
        Ok(())
    );
    for (key, body) in [
        (format!("seen/{id}"), seen("two\nlines", json!([]))),
        (format!("seen/{id}"), seen("Moot", json!(["b", "a"]))),
        (
            format!("seen/{}", hex::encode([2; 32])),
            seen("Moot", json!([])),
        ),
        (
            format!("place/{id}"),
            json!({"root": id, "chat": id, "default_channel": "general"}),
        ),
        (
            format!("community/{}", id.replace("01", "0A")),
            good.0[&format!("community/{id}")].clone(),
        ),
        (format!("ticket/{id}"), json!("an address")),
        (
            format!("place/{id}"),
            json!({"root": "03".repeat(32), "chat": "04".repeat(32), "default_channel": "general", "key": "secret"}),
        ),
    ] {
        assert!(with(key.clone(), body).is_err(), "{key}");
    }
}

#[test]
fn a_save_is_judged_by_what_it_changes() {
    let mut stray = records(&[community(4, Chosen::Joined, 1)]);
    stray.0.retain(|key, _| !key.starts_with("community/"));
    let pool: Vec<Records> = [
        community(1, Chosen::Joined, 5),
        community(9, Chosen::Left, 7),
    ]
    .iter()
    .map(|one| records(std::slice::from_ref(one)))
    .chain([stray])
    .collect();
    let accepted = judged_over(&VOCABULARY, &Communities, &pool[0], &pool, 300);
    assert!(accepted > 20 && accepted < 290, "{accepted}");
}
