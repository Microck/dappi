# releasing dappi

## versioning

- while in `0.x.y`, bump `0.1.x` for bug fixes and backwards-compatible additions, and `0.x.0` for breaking public API changes.
- cut `1.0.0` once `dappi` has completed live end-to-end updates in at least one desktop app across windows, macos, and linux.

## one-time bootstrap (`0.1.0`)

crates.io cannot attach OIDC Trusted Publishing to a crate name that does not exist yet, so `0.1.0` goes out once with a temporary token:

1. on [crates.io/settings/tokens](https://crates.io/settings/tokens), create a short-lived token with **only** the `publish-new` scope.
2. verify the tarball locally and publish `0.1.0`:
   ```sh
   cargo package --list
   cargo publish --dry-run --locked
   CARGO_REGISTRY_TOKEN="<token>" cargo publish --locked
   ```
3. immediately revoke that bootstrap token on crates.io.
4. on crates.io under `dappi` -> **Settings -> Trusted Publishing**, add GitHub:
   - repository owner: `Microck`
   - repository name: `dappi`
   - workflow filename: `release.yml`
   - environment: leave blank (unless you add a `release` environment in GitHub repo settings)
5. push the `v0.1.0` tag so `.github/workflows/release.yml` runs the 3-OS gate, detects `0.1.0` is already on crates.io, and creates the GitHub Release from `CHANGELOG.md`:
   ```sh
   git tag -a v0.1.0 -m "v0.1.0"
   git push origin v0.1.0
   ```
6. once published, update the `Cargo.toml` snippet in `README.md` from `git = "..."` to `dappi = "0.1"`.

## every release after `0.1.0` (`vX.Y.Z`)

1. bump `version` in `Cargo.toml`, update `Cargo.lock` (`cargo check`), and move entries in `CHANGELOG.md` from `## [Unreleased]` into `## [X.Y.Z] - YYYY-MM-DD` with updated compare links at the bottom.
2. run local sanity checks:
   ```sh
   cargo test --all-features
   cargo clippy --all-targets --all-features -- -D warnings
   cargo publish --dry-run --locked
   ```
3. commit, push `main`, and push the annotated tag:
   ```sh
   git add Cargo.toml Cargo.lock CHANGELOG.md
   git commit -m "chore: release vX.Y.Z"
   git push origin main
   git tag -a vX.Y.Z -m "vX.Y.Z"
   git push origin vX.Y.Z
   ```

pushing `vX.Y.Z` triggers `.github/workflows/release.yml`:
- checks that the tag matches `Cargo.toml` and has a section in `CHANGELOG.md`.
- runs the full `windows-latest`, `macos-latest`, and `ubuntu-latest` test and clippy matrix.
- exchanges a short-lived OIDC token via `rust-lang/crates-io-auth-action@v1` (zero stored secrets) and runs `cargo publish --locked`.
- publishes the GitHub Release using the matching `CHANGELOG.md` notes.

## emergency yank

if a published version has a critical defect, yank it on crates.io (never delete or force-repush a published tag):

```sh
cargo yank --version X.Y.Z dappi
```

then cut a patch release `vX.Y.(Z+1)`.
