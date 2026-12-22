use gemot_site::clip::{ClipError, ClipPayloadV1, clip_address, clip_body};
use gemot_site::clip_file::{ClipFileError, ClipLink, open_clip_file, pack_clip};
use gemot_site::editions::{EditionOperation, EditionWriter, SigningKey};

struct Published {
    key: [u8; 32],
    operations: Vec<EditionOperation>,
    payloads: Vec<Vec<u8>>,
}

fn published(seed: u8, bodies: &[&str]) -> Published {
    let signing = SigningKey::from_bytes(&[seed; 32]);
    let key = *signing.verifying_key().as_bytes();
    let mut writer = EditionWriter::new(signing);
    let (mut operations, mut payloads) = (Vec::new(), Vec::new());
    for body in bodies {
        let clip = ClipPayloadV1::new("https://example.test/essay", Some("An essay"), None, body);
        operations.push(
            writer
                .append(&clip_body(&clip, "turnstone", 7).unwrap())
                .unwrap(),
        );
        payloads.push(clip.encode().unwrap());
    }
    Published {
        key,
        operations,
        payloads,
    }
}

impl Published {
    fn file(&self, at: usize) -> Vec<u8> {
        pack_clip(&self.operations[..=at], &self.payloads[at]).unwrap()
    }

    fn address(&self, at: usize) -> gemot_site::address::KnotAddress {
        let probe = open_clip_file(&self.open_address(), &self.file(at), None).unwrap();
        clip_address(self.key, probe.frame.edition.id)
    }

    fn open_address(&self) -> gemot_site::address::KnotAddress {
        let mut address = clip_address(self.key, gemot_site::editions::EditionId([0; 32]));
        address.pin = None;
        address
    }
}

#[test]
fn a_file_opens_to_the_clip_its_address_names() {
    let one = published(1, &["A passage.\n"]);
    let opened = open_clip_file(&one.address(0), &one.file(0), None).unwrap();
    assert_eq!(opened.frame.payload.knot_body, "A passage.\n");
    assert_eq!(
        opened.frame.payload.source_url,
        "https://example.test/essay"
    );
    assert!(opened.newer.is_none());
}

#[test]
fn every_changed_or_missing_byte_refuses() {
    let one = published(1, &["A passage.\n"]);
    let (address, file) = (one.address(0), one.file(0));
    for at in 0..file.len() {
        let mut changed = file.clone();
        changed[at] ^= 1;
        assert!(
            open_clip_file(&address, &changed, None).is_err(),
            "byte {at}"
        );
        assert!(
            open_clip_file(&address, &file[..at], None).is_err(),
            "cut at {at}"
        );
    }
}

#[test]
fn another_publishers_file_refuses() {
    let (one, two) = (
        published(1, &["A passage.\n"]),
        published(2, &["A passage.\n"]),
    );
    assert!(open_clip_file(&one.address(0), &two.file(0), None).is_err());
}

#[test]
fn a_swapped_clip_in_a_well_formed_file_refuses() {
    let (one, two) = (
        published(1, &["A passage.\n"]),
        published(1, &["Another.\n"]),
    );
    let forged = pack_clip(&one.operations, &two.payloads[0]).unwrap();
    assert!(matches!(
        open_clip_file(&one.address(0), &forged, None),
        Err(ClipFileError::Clip(ClipError::PayloadMismatch))
    ));
}

#[test]
fn an_older_edition_opens_when_named_and_refuses_as_the_newest() {
    let two = published(1, &["First.\n", "Second.\n"]);
    let known = open_clip_file(&two.open_address(), &two.file(1), None).unwrap();
    assert!(matches!(
        open_clip_file(&two.open_address(), &two.file(0), Some(&known.evidence)),
        Err(ClipFileError::OlderThanKnown)
    ));
    let named = open_clip_file(&two.address(0), &two.file(0), Some(&known.evidence)).unwrap();
    assert_eq!(named.frame.payload.knot_body, "First.\n");
    assert_eq!(named.newer, Some(known.frame.edition.id));
}

#[test]
fn a_publisher_who_signed_two_histories_refuses() {
    let (one, rival) = (
        published(1, &["A passage.\n"]),
        published(1, &["Another.\n"]),
    );
    let known = open_clip_file(&one.address(0), &one.file(0), None).unwrap();
    assert!(open_clip_file(&rival.address(0), &rival.file(0), Some(&known.evidence)).is_err());
}

#[test]
fn a_web_link_and_a_bare_address_name_the_same_edition() {
    let one = published(1, &["A passage.\n"]);
    let address = one.address(0);
    let web = ClipLink::parse(&format!(
        " https://host.example/clips/open.html#{address}\n"
    ))
    .unwrap();
    let bare = ClipLink::parse(&address.to_string()).unwrap();
    assert_eq!(web.address, bare.address);
    assert_eq!(
        web.page.as_deref(),
        Some("https://host.example/clips/open.html")
    );
    assert_eq!(web.file_name(), bare.file_name());
    assert_eq!(
        web.to_string(),
        format!("https://host.example/clips/open.html#{address}")
    );
    assert!(ClipLink::parse("https://host.example/clips/open.html").is_none());
    assert!(ClipLink::parse(&one.open_address().to_string()).is_none());
}

#[test]
fn the_largest_clip_fits_its_file() {
    let body = "ö".repeat(500_000);
    let one = published(1, &[&body]);
    let file = one.file(0);
    let opened = open_clip_file(&one.address(0), &file, None).unwrap();
    assert_eq!(opened.frame.payload.knot_body, body);
}
