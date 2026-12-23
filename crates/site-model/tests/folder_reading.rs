use gemot_site::folder::Folder;
use gemot_site::folder_reading::{MAX_READING_BYTES, media_type_of};

fn folder(files: &[(&str, &[u8])]) -> Folder {
    let files = files
        .iter()
        .map(|(path, bytes)| ((*path).into(), media_type_of(path).into(), bytes.to_vec()));
    Folder::new("Garden", files).unwrap()
}

#[test]
fn text_files_are_shown_with_the_index_first_and_the_rest_are_only_named() {
    let reading = folder(&[
        ("bins/how_to.md", b"Turn *weekly*.\n"),
        ("index.md", b"# Garden\n"),
        ("map.png", &[0x89, b'P', 0, 1]),
        ("site.html", b"<script>alert(1)</script>"),
    ])
    .reading();
    let place = |text: &str| {
        reading
            .find(text)
            .unwrap_or_else(|| panic!("{text}: {reading}"))
    };
    assert!(place("# Garden") < place("Turn *weekly*."));
    place("- map\\.png (4 bytes, not shown here)\n");
    place("- site\\.html (25 bytes, not shown here)\n");
    place("**bins\\/how\\_to\\.md**");
    assert!(!reading.contains("<script>"));
}

#[test]
fn plain_text_cannot_leave_its_fence() {
    let reading = folder(&[("a.txt", b"one\n````\n# not a heading\n")]).reading();
    assert!(reading.contains("`````\none\n````\n# not a heading\n`````"));
}

#[test]
fn text_that_is_too_long_or_broken_is_only_named() {
    let long = vec![b'a'; MAX_READING_BYTES + 1];
    let reading = folder(&[("bad.txt", &[0xff, 0xfe]), ("long.md", &long)]).reading();
    assert_eq!(reading.matches("not shown here").count(), 2);
    assert!(reading.len() < 200);
}
