use gemot_site::address::KnotAddress;
use gemot_site::clip::{ClipPayloadV1, clip_address, clip_body};
use gemot_site::clip_file::pack_clip;
use gemot_site::editions::{
    EditionBody, EditionLimits, EditionOperation, EditionWriter, SigningKey, verify_edition_chain,
};
use gemot_site::folder::{Folder, folder_address, folder_body, pack_folder};
use gemot_site::shared_link::{SharedKind, open_shared};

fn signed(
    body: &EditionBody,
    address: fn([u8; 32], gemot_site::editions::EditionId) -> KnotAddress,
) -> (KnotAddress, Vec<EditionOperation>) {
    let key = SigningKey::from_bytes(&[3; 32]);
    let public = *key.verifying_key().as_bytes();
    let operations = vec![EditionWriter::new(key).append(body).unwrap()];
    let chain = verify_edition_chain(&public, &operations, EditionLimits::default()).unwrap();
    (address(public, chain.head().id), operations)
}

#[test]
fn an_address_opens_the_kind_of_file_it_names_and_not_the_other() {
    let clip = ClipPayloadV1::new("https://example.test/a", Some("Compost"), None, "Bins.\n");
    let (clip_at, operations) = signed(&clip_body(&clip, "test", 7).unwrap(), clip_address);
    let clip_file = pack_clip(&operations, &clip.encode().unwrap()).unwrap();
    let files = [(
        "index.md".into(),
        "text/markdown".into(),
        b"Worms.\n".to_vec(),
    )];
    let folder = Folder::new("Garden", files).unwrap();
    let (folder_at, operations) = signed(&folder_body(&folder, "test", 7).unwrap(), folder_address);
    let folder_file = pack_folder(&operations, &folder).unwrap();

    let opened = open_shared(&clip_at, &clip_file, None).unwrap();
    assert_eq!(opened.kind, SharedKind::Clip);
    assert_eq!(opened.source_url.as_deref(), Some("https://example.test/a"));
    assert_eq!(opened.markdown, "Bins.\n");
    let opened = open_shared(&folder_at, &folder_file, None).unwrap();
    assert_eq!(opened.kind, SharedKind::Folder);
    assert_eq!(opened.title.as_deref(), Some("Garden"));
    assert!(opened.markdown.contains("Worms."));

    assert!(open_shared(&clip_at, &folder_file, None).is_err());
    assert!(open_shared(&folder_at, &clip_file, None).is_err());
    let mut changed = folder_file.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    assert!(
        open_shared(&folder_at, &changed, None)
            .unwrap_err()
            .not_the_file()
    );
}
