use gemot_site::MAX_ENCODED_SNAPSHOT_BYTES;
use gemot_site::published_pages::{
    MAX_PUBLISHED_PAGE_TITLE_BYTES, MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES, OfferedKeeperV1,
    OfferedRouteV1, PUBLISHED_PAGES_VERSION, PageKeeperV1, PageRouteName, PendingKeeperOpV1,
    PublishedPageActionV1, PublishedPageAddressV1, PublishedPageChunkV1, PublishedPagePrepareV1,
    PublishedPageStateV1, PublishedPageSummaryV1, PublishedPagesStatusV1, upload_page_chunks,
};

const NODE_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[test]
fn prepare_chunk_and_action_round_trip_and_respect_limits() {
    let snapshot = vec![0x42; MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES * 2 + 19];
    let prepare = PublishedPagePrepareV1::for_snapshot(
        Some("page_01".into()),
        "Field Notes on Harbour Ice",
        PageKeeperV1::PairedDevice {
            node_id: NODE_A.into(),
            label: "O-PC".into(),
        },
        vec![PageRouteName::tor(), PageRouteName::i2p()],
        true,
        &snapshot,
    );
    prepare.validate().unwrap();
    let encoded = serde_json::to_vec(&prepare).unwrap();
    let decoded: PublishedPagePrepareV1 = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded, prepare);
    assert_eq!(decoded.chunks, 3);

    let chunks: Vec<_> = upload_page_chunks(&snapshot).collect();
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].bytes.len(), MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES);
    assert_eq!(chunks[2].bytes.len(), 19);
    for chunk in &chunks {
        chunk.validate().unwrap();
        let round: PublishedPageChunkV1 =
            serde_json::from_slice(&serde_json::to_vec(chunk).unwrap()).unwrap();
        assert_eq!(&round, chunk);
    }

    let action = PublishedPageActionV1 {
        page_id: "page_01".into(),
    };
    action.validate().unwrap();
    let action_round: PublishedPageActionV1 =
        serde_json::from_slice(&serde_json::to_vec(&action).unwrap()).unwrap();
    assert_eq!(action_round, action);

    let mut empty = prepare.clone();
    empty.total_bytes = 0;
    empty.chunks = 0;
    assert!(empty.validate().is_err());

    let mut oversized = prepare.clone();
    oversized.total_bytes = MAX_ENCODED_SNAPSHOT_BYTES as u64 + 1;
    oversized.chunks = oversized
        .total_bytes
        .div_ceil(MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES as u64) as u32;
    assert!(oversized.validate().is_err());

    let mut wrong_chunks = prepare.clone();
    wrong_chunks.chunks = 2;
    assert!(wrong_chunks.validate().is_err());

    let mut bad_title = prepare.clone();
    bad_title.title = "x".repeat(MAX_PUBLISHED_PAGE_TITLE_BYTES + 1);
    assert!(bad_title.validate().is_err());

    let mut traversal_id = prepare.clone();
    traversal_id.page_id = Some("../escape".into());
    assert!(traversal_id.validate().is_err());

    let mut duplicate_routes = prepare;
    duplicate_routes.routes = vec![PageRouteName::tor(), PageRouteName::tor()];
    assert!(duplicate_routes.validate().is_err());

    let bad_chunk = PublishedPageChunkV1 {
        index: 0,
        bytes: vec![0u8; MAX_PUBLISHED_PAGE_UPLOAD_CHUNK_BYTES + 1],
    };
    assert!(bad_chunk.validate().is_err());
}

#[test]
fn status_round_trips_every_state_and_marks_unknown_routes_unavailable() {
    let raw_json = serde_json::json!({
        "version": PUBLISHED_PAGES_VERSION,
        "this_computer": "Y-PC",
        "vault_locked": false,
        "shared_address": false,
        "offered_routes": [
            { "route": "tor", "available": true },
            { "route": "i2p", "available": false, "unavailable_reason": "this build has no I2P; build it with the `i2p` feature" },
            { "route": "future-mixnet", "available": true }
        ],
        "paired_keepers": [
            {
                "node_id": NODE_A,
                "label": "O-PC",
                "connected": false,
                "unreachable_since_ms": 1798600000000u64
            }
        ],
        "pages": [
            {
                "id": "note-alpha",
                "title": "Alpha",
                "log": ([7u8; 32]),
                "edition": 0,
                "snapshot_digest": ([9u8; 32]),
                "published_ms": 1798600001000u64,
                "keeper": { "kind": "this_computer" },
                "routes": ["tor", "unlisted-mesh"],
                "addresses": [
                    {
                        "route": "tor",
                        "host": "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
                        "url": "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
                        "reachable": false
                    }
                ],
                "state": { "state": "getting_address" },
                "resume_on_restart": true
            },
            {
                "id": "note-beta",
                "title": "Beta",
                "log": ([8u8; 32]),
                "edition": 3,
                "snapshot_digest": ([10u8; 32]),
                "published_ms": 1798600002000u64,
                "keeper": {
                    "kind": "paired_device",
                    "node_id": NODE_A,
                    "label": "O-PC"
                },
                "routes": ["tor"],
                "addresses": [
                    {
                        "route": "tor",
                        "host": "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
                        "url": "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
                        "reachable": true
                    }
                ],
                "state": {
                    "state": "keeper_not_answering",
                    "computer": "O-PC",
                    "since_ms": 1798600005000u64,
                    "pending": "stop"
                },
                "resume_on_restart": true
            }
        ]
    });

    let bytes = serde_json::to_vec(&raw_json).unwrap();
    let status = PublishedPagesStatusV1::decode_json(&bytes).expect("unknown routes must parse");
    assert_eq!(status.pages.len(), 2);
    assert!(status.pages[0].is_checking_reachability());
    assert_eq!(
        status.pages[1].state,
        PublishedPageStateV1::KeeperNotAnswering {
            computer: "O-PC".into(),
            since_ms: 1798600005000,
            pending: Some(PendingKeeperOpV1::Stop),
        }
    );

    let mixnet = status.route_offer(&PageRouteName::from("future-mixnet"));
    assert!(!mixnet.available);
    assert!(
        mixnet
            .unavailable_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("future-mixnet")),
        "{mixnet:?}"
    );

    let unlisted = status.route_offer(&PageRouteName::from("unlisted-mesh"));
    assert!(!unlisted.available);
    assert!(unlisted.unavailable_reason.is_some());

    let client_offers = status.client_offers();
    assert_eq!(client_offers.len(), 4);
    assert!(client_offers[0].available);
    assert!(!client_offers[1].available);
    assert!(!client_offers[2].available);
    assert!(!client_offers[3].available);

    let reencoded = status.encode_json().unwrap();
    let round = PublishedPagesStatusV1::decode_json(&reencoded).unwrap();
    assert_eq!(round, status);

    for state in [
        PublishedPageStateV1::Saving,
        PublishedPageStateV1::GettingAddress,
        PublishedPageStateV1::Reachable,
        PublishedPageStateV1::NotReachable {
            reason: "Tor directory bootstrap timed out".into(),
        },
        PublishedPageStateV1::Stopped,
        PublishedPageStateV1::KeeperNotAnswering {
            computer: "O-PC".into(),
            since_ms: 42,
            pending: Some(PendingKeeperOpV1::Update),
        },
    ] {
        let summary = PublishedPageSummaryV1 {
            id: "state-check".into(),
            title: "State Check".into(),
            log: Some([1u8; 32]),
            edition: Some(1),
            snapshot_digest: [2u8; 32],
            published_ms: Some(100),
            keeper: PageKeeperV1::ThisComputer,
            routes: vec![PageRouteName::tor()],
            addresses: vec![PublishedPageAddressV1 {
                route: PageRouteName::tor(),
                host: "example.onion".into(),
                url: "http://example.onion/".into(),
                reachable: matches!(state, PublishedPageStateV1::Reachable),
                problem: None,
            }],
            state,
            resume_on_restart: false,
        };
        summary.validate().unwrap();
        let wrapper = PublishedPagesStatusV1 {
            version: PUBLISHED_PAGES_VERSION,
            this_computer: "T-PC".into(),
            vault_locked: true,
            shared_address: false,
            offered_routes: vec![OfferedRouteV1::available(PageRouteName::tor())],
            paired_keepers: vec![OfferedKeeperV1 {
                node_id: NODE_A.into(),
                label: "O-PC".into(),
                connected: true,
                unreachable_since_ms: None,
            }],
            pages: vec![summary],
        };
        let decoded = PublishedPagesStatusV1::decode_json(&wrapper.encode_json().unwrap()).unwrap();
        assert_eq!(decoded, wrapper);
    }
}
