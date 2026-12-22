# mere-site

Portable native-site profiles, page metadata, manifest validation and canonical
`PublishedSnapshotV1` records shared by Knot and Djinn. The default library has
no editor, filesystem, protocol server, runtime, identity or persistence dependencies.

Optional feature `history` adds `history::SiteHistory<B>` over a host-supplied
Muniment backend: explicit record/list/load operations, separately versioned
checkpoint journals and exact V1 snapshot blobs. Hosts assign `SiteId`, clock,
labels and capacity limits. Recording requires transactional read/write support;
competing changes refuse rather than overwrite. Failed journal commits may
leave unreferenced blobs. No pruning, collection or publication is automatic.

The snapshot's exact JSON representation and BLAKE3 digest preserve Knot's V1
handoff. Fixed compatibility fixtures cover Scroll, Gemini, Spartan and Micron,
including Unicode, CRLF and native metadata. V1's profile-specific filenames,
validation and byte ceilings are unchanged.

Knot supplies saved files and protocol-serving adapters. Djinn supplies durable
custody and listener lifetime. Replication and publication authority remain
owned by their existing layers.

The default build also carries the ordinary-site reader: `site_log` verifies a
Stickleback edition chain from an Ed25519 log key alone and opens the snapshot the
newest edition names; `SiteLogHistory` remembers the head per key and refuses known
rollback and equivocation. `remembered` is the one store (compare-and-write, clock
high-water mark, capacity bound, corrupt-state refusal) that this adapter and the
Gemot `publication` adapter share. Neither needs a carrier; only the latter needs Gemot.

Optional `publication` binds retained Gemini, Scroll and Micron snapshots to
Gemot's signed contributions and causal collections. Eidetic's `save_schema`
and `save_typed` retain `publication::snapshot_schema()` and the snapshot itself;
the typed binding preserves exact canonical V1 bytes. The host explicitly chooses
privacy, provenance, trust, backend and any acquisition. No content is promoted
to public automatically.

`publication::contribute` verifies locally retained PublicPortable content and
calls Gemot's stable-identity membership/capability gate. Select the returned
operation with Gemot's existing collection command and observed heads.
`SiteSelection` names that contribution at an exact `CollectionVersion`;
`publication::open` rechecks current effective selection around local resolution.
Anonymous public readers do not need Moot membership. `OpenedSite::page("/")`
maps to the native index and returns complete native metadata and bytes.

`SiteBindingV1` supplies explicit endpoint policy: pin a contribution, or follow
a collection with exactly one effective site. `open_binding` observes current
authority before opening the exact version. Pinning still requires effective
collection membership; it cannot override withdrawal or revoked authority.
Following refuses empty or ambiguous collections and never chooses by timestamp.

`publish_public_snapshot` explicitly retains public bytes, authors the signed
contribution and selects it against observed heads. Optional replacement uses
existing collection operations. A later refusal returns already-authored
contribution/operation references; it does not claim those effects rolled back.

Opening is a point-in-time read. Hosts revalidate when their serving policy
requires current authority. This feature supplies neither a listener nor a
hosting promise, actor, automatic latest-version rule or cross-Moot signed
publication revision. Protocol replies and peer acquisition remain separate.
Spartan's existing V1 model stays available but is outside this first binding.

Run `cargo test --manifest-path crates/site-model/Cargo.toml` from the Gemot repository.
Run `cargo test --manifest-path crates/site-model/Cargo.toml --features history` for durable reopen, failure and
concurrent-checkpoint controls.
Run `cargo test --manifest-path crates/site-model/Cargo.toml --features publication,history` for signed selection,
fork/withdrawal controls and all three native publication profiles after reopen.

## Folders, and links for named people

`folder` shares a set of files as one signed edition and one static file. The edition names a manifest that lists each path, size and digest. Paths that could leave the folder or clash on another system refuse.

`named` (feature `named`) locks a folder or a clip to chosen people. `reader_keys` takes their `share` agreement keys from the signed persona documents a `Directory` holds, one per device. The content key goes to each reader key through HPKE (RFC 9180, X25519, HKDF-SHA256, ChaCha20-Poly1305) and the content is under XChaCha20-Poly1305, both bound to the publisher's log key. The edition names the locked bytes, so a holder or host can check the file without a key.

- A forwarded link still finds the file, but opens nothing for a persona it doesn't name.
- A host sees the publisher's key, the tool, the time, the size and the number of reader keys. It sees no titles, paths, contents or reader identities.
- Removing a reader changes later files only. A reader who already has a file can still open it, and anything opened can be copied. To end access for people who never fetched it, stop serving it.
- One device's key opens every file locked to that key. There is no forward secrecy, because a late reader has to be able to open the file.
- `republish` starts an unlocked edition under the republisher's own key.

Run `cargo test --manifest-path crates/site-model/Cargo.toml --features named`.

## Format generation (V2)

Enable `generate` for `BuildRequest`, `BuildOptions` and checked `GeneratedSiteV2` artifacts. Source profiles are Gemtext, Scroll and CommonMark; writers target Gemtext, Scroll, Markdown and HTML. Errand owns both native grammars; Pulldown Cmark owns CommonMark parsing/HTML rendering. `reject_loss` defaults to true. Unsupported input actions, relation metadata, nonconsecutive/alphabetic Scroll ordinals and level-five textual-title conversion refuse explicitly; a matching native profile can instead set `preserve_native_bytes` to retain exact bodies. Literal native V1 envelopes and their digests stay unchanged.

HTML template/container, escaped banner/footer, title suffix, included CSS, remote-image policy, link schemes and smaller byte ceilings are caller-selected. Pages use bounded flat filenames; assets use `assets/NAME`. Local links are rewritten to output names, unknown local targets refuse, and lossy native projections need explicit opt-in with diagnostics. The V2 envelope retains original author metadata and input hashes, output bytes, settings, assets and diagnostics. It promises deterministic artifacts for that input/profile, rather than lossless conversion among every pair. HTML is an output profile; arbitrary HTML input and JavaScript/Lua execution are separate extensions.

The host's `site-build native SITE_DIR html OUTPUT_DIR` reads a completed saved site; `site-build project REQUEST.json markdown OUTPUT_DIR` reads a V2 `BuildRequest` (see the fixed writer project fixture). Output directories must be new. `open_export` compares every page/asset against the canonical envelope; `reply` is a protocol-neutral map lookup. `native_publication` feeds asset-free Gemtext/Scroll artifacts to the existing matching protocol handler. Building/exporting does not publish or start a listener.
