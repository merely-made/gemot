# Gemot

Experimental community governance, membership, standing, small-web site
generation, and federation layer of the Merely stack (promoted from
[Mere](https://github.com/merely-made/mere) on 2026-10-19).

## Workspace

| Crate | Path | Role |
| --- | --- | --- |
| `gemot` | [`crates/gemot`](crates/gemot) | Group membership, ACLs, roles, and signed membership-loss commitments |
| `gemot-address` | [`crates/address`](crates/address) | `knot://` release-address grammar with zero carrier or storage dependencies |
| `mooting` | [`crates/mooting`](crates/mooting) | Proposals, tallying, and moot governance rules |
| `mien` | [`crates/mien`](crates/mien) | Member standing, profiles, and community presentation |
| `moothold` | [`crates/moothold`](crates/moothold) | Relay pools, bounded hosting consent, and community publication storage |
| `commons-spine` | [`crates/commons`](crates/commons) | Shared graph and channel convergence profile for Places |
| `community-records` | [`crates/community-records`](crates/community-records) | Nested workspace: the communities a person belongs to, as records of a domain Djinn keeps |
| `gemot-site`, `gemot-site-host` | [`crates/site-model`](crates/site-model), [`crates/site-host`](crates/site-host) | Nested workspaces: shared small-web site model, Gemtext/Scroll/Markdown/HTML writers (`site-build`), local serving, and `site-publish` |

## Boundaries

Gemot owns group authority and publication rules while delegating validated
operation storage and group encryption to
[Eidetic](https://github.com/merely-made/eidetic)'s `stickleback`, live peer
sessions to [Murm](https://github.com/merely-made/murm)'s `murm-sync`, and
identity proofs to [Dramatis](https://github.com/merely-made/dramatis). Active
plans live in [`design_docs/DOC_README.md`](design_docs/DOC_README.md).

## Build and check

```sh
cargo test --workspace
cargo test --manifest-path crates/site-model/Cargo.toml
cargo test --manifest-path crates/site-host/Cargo.toml
```

Builds on stable Rust (`rust-toolchain.toml`, MSRV 1.97.1). `Cargo.lock` is
untracked (`house resolved show <commit>`); enable commit hooks with
`prek install` and run `prek run --all-files`.

## License

MPL-2.0.

---

*This readme is periodically refreshed with an automated workflow. I edit as needed but take it with a grain of salt!*
