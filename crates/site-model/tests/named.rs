#![cfg(feature = "named")]

use ed25519_dalek::Signer;
use gemot_site::address::KnotAddress;
use gemot_site::clip::{ClipError, ClipPayloadV1, clip_address, fork_body};
use gemot_site::clip_file::{ClipFileError, ClipLink, open_clip_file};
use gemot_site::editions::{EditionOperation, EditionWriter, SigningKey};
use gemot_site::folder::{
    Folder, FolderError, folder_address, folder_body, open_folder_file, pack_folder,
};
use gemot_site::named::{
    ContentKey, Lock, MAX_LOCK_BYTES, MAX_READERS, NamedError, READER_LABEL, lock_on, name_clip,
    name_folder, open_named_clip, open_named_folder, open_with_key, pack_named_clip,
    pack_named_folder, reader_keys,
};
use gemot_site::shared_link::{open_shared, open_shared_as};
use insigne::document::Role;
use insigne::document::device::DeviceDocument;
use insigne::document::directory::Directory;
use insigne::document::persona::PersonaDocument;
use personae::DeviceAgreement;

fn reader(seed: u8) -> DeviceAgreement {
    DeviceAgreement::from_secret([seed; 32])
}

fn author(seed: u8) -> ([u8; 32], EditionWriter) {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    (
        *signing.verifying_key().as_bytes(),
        EditionWriter::new(signing),
    )
}

fn folder(note: &str) -> Folder {
    let file = |path: &str, bytes: &[u8]| (path.into(), "text/plain".into(), bytes.to_vec());
    Folder::new(
        "Trip",
        [
            file("notes/day one.txt", note.as_bytes()),
            file("empty.txt", b""),
            file("copy.txt", note.as_bytes()),
            file("large.bin", &vec![7; 2 * 1024 * 1024 + 5]),
        ],
    )
    .unwrap()
}

struct Shared {
    link: String,
    file: Vec<u8>,
    operations: Vec<EditionOperation>,
}

fn share(readers: &[[u8; 32]], note: &str) -> Shared {
    let (key, mut writer) = author(1);
    let content = name_folder(&key, readers, &folder(note), "turnstone", 7).unwrap();
    let operations = vec![writer.append(&content.body).unwrap()];
    let file = pack_named_folder(&operations, &content).unwrap();
    let chain = gemot_site::editions::verify_edition_chain(&key, &operations, Default::default());
    let address = folder_address(key, chain.unwrap().head().id);
    Shared {
        link: format!("https://files.example/open.html#{address}"),
        file,
        operations,
    }
}

fn address(link: &str) -> KnotAddress {
    ClipLink::parse(link).unwrap().address
}

#[test]
fn a_named_folder_opens_for_each_named_reader_and_nobody_the_link_is_forwarded_to() {
    let (ann, ben, eve) = (reader(10), reader(11), reader(12));
    let shared = share(&[ann.public_key(), ben.public_key()], "Meet at noon.");
    let address = address(&shared.link);
    for named in [&ann, &ben] {
        let opened = open_named_folder(&address, &shared.file, &named.secret(), None).unwrap();
        assert_eq!(opened.folder, folder("Meet at noon."));
    }
    assert!(matches!(
        open_named_folder(&address, &shared.file, &eve.secret(), None),
        Err(FolderError::Named(NamedError::NotForThisReader))
    ));
    assert!(matches!(
        open_folder_file(&address, &shared.file, None),
        Err(FolderError::Sealed)
    ));
    assert!(
        open_shared(&address, &shared.file, None)
            .unwrap_err()
            .sealed()
    );
    let opened = open_shared_as(&address, &shared.file, &ann.secret(), None).unwrap();
    assert_eq!(opened.title.as_deref(), Some("Trip"));
    let refused = open_shared_as(&address, &shared.file, &eve.secret(), None).unwrap_err();
    assert!(!refused.sealed());
    assert_eq!(refused.to_string(), "This is only for the people it names");
}

#[test]
fn a_device_unlocks_one_file_from_its_lock_and_the_key_opens_no_other() {
    let (ann, eve) = (reader(10), reader(12));
    let shared = share(&[ann.public_key()], "Meet at noon.");
    let address = address(&shared.link);
    let sent = lock_on(&address, &shared.file, None).unwrap().to_bytes();
    assert!(sent.len() <= MAX_LOCK_BYTES);
    let lock = Lock::from_bytes(&sent).unwrap();
    assert_eq!(lock.key(&eve.secret()), Err(NamedError::NotForThisReader));
    let key = ContentKey::from_bytes(*lock.key(&ann.secret()).unwrap().as_bytes());
    let opened = open_with_key(&address, &shared.file, &key, None).unwrap();
    assert_eq!(opened.title.as_deref(), Some("Trip"));

    let other = share(&[ann.public_key()], "Meet at one.");
    let elsewhere = ClipLink::parse(&other.link).unwrap().address;
    assert!(open_with_key(&elsewhere, &other.file, &key, None).is_err());

    for damaged in [&sent[1..], &sent[..sent.len() - 1], &[2][..], &[]] {
        assert_eq!(Lock::from_bytes(damaged), Err(NamedError::Shape));
    }
    assert_eq!(
        Lock::from_bytes(&[sent.as_slice(), &[0]].concat()),
        Err(NamedError::Shape)
    );
}

#[test]
fn the_file_shows_a_host_no_names_contents_or_reader_keys() {
    let ann = reader(10).public_key();
    let shared = share(&[ann], "Meet at noon.");
    for secret in [&b"Meet at noon."[..], b"day one", b"Trip", &ann] {
        assert!(!shared.file.windows(secret.len()).any(|w| w == secret));
    }
}

#[test]
fn another_author_cannot_pass_off_the_locked_content_as_theirs() {
    let ann = reader(10);
    let shared = share(&[ann.public_key()], "Meet at noon.");
    let (thief, mut writer) = author(2);
    let own = address(&shared.link);
    let body = open_named_folder(&own, &shared.file, &ann.secret(), None)
        .unwrap()
        .edition
        .body;
    let content = name_folder(&thief, &[ann.public_key()], &folder("x"), "t", 7).unwrap();
    let operation = writer.append(&body).unwrap();
    let chain = gemot_site::editions::verify_edition_chain(
        &thief,
        &[operation.clone()],
        Default::default(),
    );
    let stolen = folder_address(thief, chain.unwrap().head().id);
    let swapped = pack_named_folder(std::slice::from_ref(&operation), &content).unwrap();
    assert!(matches!(
        open_named_folder(&stolen, &swapped, &ann.secret(), None),
        Err(FolderError::ContentMismatch)
    ));
    let (_, records) =
        stickleback::read_plain_drop(shared.file.as_slice(), Default::default()).unwrap();
    let mut records: Vec<_> = records
        .into_iter()
        .filter(|record| matches!(record, stickleback::DropRecord::BlobChunk { .. }))
        .collect();
    records.insert(0, stickleback::operation_record(&operation, true));
    let mut file = Vec::new();
    stickleback::write_plain_drop(&mut file, &records, Default::default()).unwrap();
    assert!(matches!(
        open_named_folder(&stolen, &file, &ann.secret(), None),
        Err(FolderError::Named(NamedError::NotForThisReader))
    ));
}

#[test]
fn changed_files_and_other_editions_refuse() {
    let ann = reader(10);
    let shared = share(&[ann.public_key()], "Meet at noon.");
    let address = address(&shared.link);
    for at in (0..shared.file.len()).step_by(200_003) {
        let mut changed = shared.file.clone();
        changed[at] ^= 1;
        assert!(open_named_folder(&address, &changed, &ann.secret(), None).is_err());
    }
    let other = share(&[ann.public_key()], "Meet at one.");
    assert_ne!(shared.operations, other.operations);
    assert!(open_named_folder(&address, &other.file, &ann.secret(), None).is_err());
}

#[test]
fn a_public_folder_opens_for_anyone_and_unsafe_paths_refuse() {
    let (key, mut writer) = author(1);
    let folder = folder("Open to all.");
    let operations = [writer
        .append(&folder_body(&folder, "turnstone", 7).unwrap())
        .unwrap()];
    let file = pack_folder(&operations, &folder).unwrap();
    let mut address = folder_address(key, folder.root().unwrap());
    address.pin = None;
    assert_eq!(
        open_folder_file(&address, &file, None).unwrap().folder,
        folder
    );
    let bad = [
        "../a", "/a", "a//b", "a\\b", "c:a", "", "a/.", "NUL.txt", "com1", "a.", "a\nb",
    ];
    for path in bad {
        let one = [(path.to_string(), String::new(), Vec::new())];
        assert!(Folder::new("x", one).is_err(), "{path:?}");
    }
    for pair in [["A.txt", "a.txt"], ["a", "a/b"]] {
        let two = pair.map(|path| (path.to_string(), String::new(), Vec::new()));
        assert!(Folder::new("x", two).is_err(), "{pair:?}");
    }
}

#[test]
fn reader_lists_are_bounded() {
    let (key, _) = author(1);
    let many: Vec<_> = (0..=MAX_READERS as u16)
        .map(|n| {
            let mut seed = [3; 32];
            seed[1..3].copy_from_slice(&n.to_be_bytes());
            DeviceAgreement::from_secret(seed).public_key()
        })
        .collect();
    for readers in [&[][..], &many] {
        assert!(matches!(
            name_folder(&key, readers, &folder("x"), "t", 7),
            Err(FolderError::Named(NamedError::Readers))
        ));
    }
    assert!(name_folder(&key, &many[1..], &folder("x"), "t", 7).is_ok());
}

#[test]
fn a_named_clip_opens_for_its_reader_and_an_edit_keeps_its_source() {
    let (ann, eve) = (reader(10), reader(12));
    let (key, mut writer) = author(1);
    let clip = ClipPayloadV1::new("https://example.test/essay", None, None, "A passage.\n");
    let content = name_clip(&key, &[ann.public_key()], &clip, "turnstone", 7).unwrap();
    let operations = [writer.append(&content.body).unwrap()];
    let file = pack_named_clip(&operations, &content).unwrap();
    let mut address = clip_address(key, gemot_site::editions::EditionId([0; 32]));
    address.pin = None;
    let opened = open_named_clip(&address, &file, &ann.secret(), None).unwrap();
    assert_eq!(opened.frame.payload, clip);
    let lock = lock_on(&address, &file, None).unwrap();
    let lock = Lock::from_bytes(&lock.to_bytes()).unwrap();
    let key = lock.key(&ann.secret()).unwrap();
    let unlocked = open_with_key(&address, &file, &key, None).unwrap();
    assert_eq!(unlocked.markdown, clip.knot_body);
    assert!(matches!(
        open_named_clip(&address, &file, &eve.secret(), None),
        Err(ClipFileError::Named(NamedError::NotForThisReader))
    ));
    assert!(matches!(
        open_clip_file(&address, &file, None),
        Err(ClipFileError::Clip(ClipError::Sealed))
    ));
    assert!(open_shared(&address, &file, None).unwrap_err().sealed());
    let shared = open_shared_as(&address, &file, &ann.secret(), None).unwrap();
    assert_eq!(shared.markdown, "A passage.\n");
    let fork = fork_body(&opened.frame, &clip, "knot", 8).unwrap();
    assert_eq!(fork.fork_of, Some(opened.frame.edition.id));
    assert!(fork.sealed.is_none());
}

#[test]
fn a_persona_is_named_through_its_signed_documents_and_a_dropped_device_gets_no_new_folder() {
    const TAGS: [&str; 2] = ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbb2"];
    let signing = |seed: u8| ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let public = |seed: u8| signing(seed).verifying_key().to_bytes();
    let sign = |seed: u8| {
        move |hash: &[u8; 64]| {
            Ok::<_, std::convert::Infallible>(signing(seed).sign(hash).to_bytes())
        }
    };
    let text = |object| serde_json::Value::Object(object).to_string();
    let one = PersonaDocument::new(public(1))
        .with_device(TAGS[0], public(2))
        .unwrap();
    let both = one.clone().with_device(TAGS[1], public(3)).unwrap();
    let devices = [reader(20), reader(21)];
    let persona = insigne::persona_uuid(&public(1));

    let mut directory = Directory::new();
    assert!(reader_keys(&directory, &persona).is_empty());
    let signed = both.sign("2026-12-04T00:00:00Z", sign(1)).unwrap();
    directory.take_persona(&text(signed)).unwrap();
    for (at, tag) in TAGS.iter().enumerate() {
        let device = DeviceDocument::new(&both, tag)
            .unwrap()
            .with_key(Role::Agree, READER_LABEL, devices[at].public_key())
            .unwrap()
            .with_key(Role::Agree, "mesh", reader(30).public_key())
            .unwrap();
        let signed = device.sign("2026-12-04T00:00:00Z", sign(2 + at as u8));
        directory.take_device(&text(signed.unwrap())).unwrap();
    }
    let opens = |keys: &[[u8; 32]], at: usize| {
        let shared = share(keys, "Meet at noon.");
        let address = address(&shared.link);
        open_named_folder(&address, &shared.file, &devices[at].secret(), None).is_ok()
    };
    let keys = reader_keys(&directory, &persona);
    assert_eq!(keys.len(), 2);
    assert!(opens(&keys, 0) && opens(&keys, 1));

    let signed = one.sign("2026-12-05T00:00:00Z", sign(1)).unwrap();
    directory.take_persona(&text(signed)).unwrap();
    let keys = reader_keys(&directory, &persona);
    assert!(opens(&keys, 0) && !opens(&keys, 1));
}
