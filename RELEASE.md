# Release Process

This document is for maintainers releasing new versions of RustNet.

## Changelog Maintenance (ongoing, not at release time)

Notable changes are added to the `## [Unreleased]` section of `CHANGELOG.md` in
the same PR that makes them; don't wait until release time and reconstruct the
list from git history. Cutting a release then just renames that section (see
step 3 below). `pre-release-check.sh` warns if `[Unreleased]` still has content
after the rename, and the release workflow's notes extraction ignores it.

## Creating a New Release

### 1. Test Platform Builds

Before tagging, verify all platform builds succeed on the current main branch:

```bash
# Ensure you're on the main branch with latest changes
git checkout main
git pull --ff-only origin main
```

1. Go to [Actions > Test Platform Builds](https://github.com/domcyrus/rustnet/actions/workflows/test-platform-builds.yml)
2. Click "Run workflow" (it builds all platforms, including static Linux builds,
   and also triggers a FreeBSD test build in the rustnet-bsd repo)
3. Wait for the workflow to complete successfully

This catches cross-platform and static linking issues before you invest time in release prep.

### 2. Prepare the Release

> **Two version tracks since the workspace split.** `Cargo.toml` carries two
> versions: the binary's `[package] version` (the user-facing `1.x` line that
> tags and packages follow) and `[workspace.package] version` (the `0.x`
> library crates `rustnet-core`/`-capture`/`-host`/`-sandbox`,
> single source of truth also referenced from
> `[workspace.dependencies]`). A normal feature
> release bumps **only the binary `[package] version`** and `rpm/rustnet.spec`.
> Bump the library version separately, and only when the libraries actually
> change in a release-worthy way. Update `[workspace.package] version` and
> all four internal `[workspace.dependencies]` versions together. For v1.7.0,
> the changed library APIs require 0.6.0; leaving them at the published 0.5.0
> would make crates.io skip the new library code.

Update the binary version in `Cargo.toml` and `rpm/rustnet.spec`, and turn the
accumulated `[Unreleased]` changelog section into the release entry:

The examples in this procedure use v1.7.0 as a release after v1.6.0. Replace
both versions with the version being prepared and its preceding tag.

```bash
# Update Cargo.toml [package] version (e.g., version = "1.7.0"), NOT the
#   [workspace.package] version unless you intend to bump the library crates.
# Update rpm/rustnet.spec Version field (e.g., Version: 1.7.0) and reset
#   Release to 1%{?dist} if a prior spec-only rebuild bumped it.

# In CHANGELOG.md:
#   1. Rename "## [Unreleased]" to "## [1.7.0] - YYYY-MM-DD" (review/polish the entries)
#   2. Add a fresh, empty "## [Unreleased]" section above it
#   3. Update the comparison links at the bottom:
#        [Unreleased]: https://github.com/domcyrus/rustnet/compare/v1.7.0...HEAD
#        [1.7.0]: https://github.com/domcyrus/rustnet/compare/v1.6.0...v1.7.0

# Update Cargo.lock and test the build
cargo build --release
```

Before committing, update documentation availability notes in every existing translation:

- Update the version labels and `/blob/vX.Y.Z/` links in the documentation-version
  notices in `README*.md`, `USAGE*.md`, `INSTALL*.md`, `SECURITY*.md`, and
  `ARCHITECTURE*.md` to the release being prepared. Preserve each link's
  language and target file. Update the README release-status text and confirm
  its highlights, GIF, and screenshots describe the release being tagged.
- Replace "unreleased" labels for features included in this release with
  "available since vX.Y.Z" (and the Chinese/Japanese equivalents). Review the
  feature summaries, examples, keyboard controls, and Windows/Npcap instructions.
  Keep historical notes about older versions accurate; do not globally replace
  every old version number. Leave features outside this release marked unreleased.
- Keep the notice that `main` may include unreleased changes for future development.

Locate these notes before each release:

```bash
rg -n 'Release status|发布状态|リリース状況|Documentation version|文档版本|[Uu]nreleased|[Dd]evelopment|尚未发布|未发布|开发版|开发版本|开发中|未リリース|開発版|/blob/v[0-9]' README*.md USAGE*.md INSTALL*.md SECURITY*.md ARCHITECTURE*.md
```

### 3. Commit Release Changes

```bash
# Stage the version, changelog, and documentation changes
git add Cargo.toml Cargo.lock CHANGELOG.md rpm/rustnet.spec
git add README*.md USAGE*.md INSTALL*.md SECURITY*.md ARCHITECTURE*.md
git commit -m "Release v1.7.0"
```

### 4. Run Pre-Release Checks

On the clean release commit, run the pre-release validation script with the
version being prepared:

```bash
./scripts/pre-release-check.sh 1.7.0
```

It checks version consistency, changelog entries, formatting, workspace Clippy
and tests, Dockerfile assets, and git status. It also tests the Docker build
when Docker is available. Fix any errors, amend the release commit, and rerun
the checks before tagging. The script warns if the new `[Unreleased]` section
contains content or Docker is unavailable.

### 5. Create and Push Git Tag

```bash
# Create an annotated tag matching the version in Cargo.toml
git tag -a v1.7.0 -m "Release v1.7.0"

# Push both the commit and the tag
git push origin main
git push origin v1.7.0
```

**Windows signing requires two approvals.** Before tagging, check the
[SignPath settings](CONTRIBUTING.md#test-windows-signing) and rehearse with
the test certificate. When the production certificate rotates, update the
release thumbprint from the new leaf certificate before running the workflow.

After pushing the tag, review the repository, tag, commit, workflow run and
file list in SignPath before approving each request. Each request has a
two-hour timeout.

1. Approve `windows-exe` for x64, x86 and ARM64. The product version must
   match the tag with a fourth component of zero (e.g. `1.9.0.0` for `v1.9.0`).
   If the ARM64 build failed, its file is missing and the release has no ARM64 ZIP.
2. Approve `windows-msi` for the two installers built with those signed binaries.

The workflow verifies the signer thumbprint, Authenticode trust and timestamp
before creating the release. A rejection, timeout or failed check stops the
release. Inspect the failed job and any pending request before retrying.

The GitHub Actions workflow will:
- Build binaries for Linux, macOS, and Windows, plus static Linux and Android archives
- Create installer packages (DEB, RPM, DMG, MSI)
- Extract release notes from `CHANGELOG.md`, falling back to generated notes if needed
- Create a draft GitHub release, upload artifacts, and publish it
- Start crates.io, Docker, COPR, PPA, and OBS publishing after the release is published
- Trigger Homebrew, Chocolatey, WinGet (`microsoft/winget-pkgs` PR via `wingetcreate`, requires classic PAT secret `WINGET_PAT` with `public_repo` scope — plus `workflow` scope if you want automatic fork syncing across upstream workflow changes), FreeBSD, and AUR updates after those publishing jobs succeed

Windows signing and packaging must succeed before a new draft is created.
If a Linux or macOS installer job fails, the release stays in draft. Inspect
job results and assets before treating the release as complete.

### 6. Verify the Release

Once the GitHub Actions workflow completes:

1. Go to the [GitHub repository releases page](https://github.com/domcyrus/rustnet/releases)
2. Verify all build and installer jobs succeeded and the published release has all expected assets
3. Check the Windows downloads on a clean Windows machine. For each
   architecture, extract the ZIP and check both the executable and MSI with
   `Get-AuthenticodeSignature -FilePath <file>`. Expect `Valid` and the release
   certificate thumbprint. ARM64 has only the ZIP. WinGet uses both MSIs,
   Chocolatey uses the x64 ZIP and Scoop Main tracks the x64 and x86 ZIPs. Check the new versions before announcing
   package availability.
4. Review the automatically extracted release notes
5. Check downstream package updates completed (Homebrew, Chocolatey, WinGet, Scoop, FreeBSD, AUR, crates.io/docs.rs, Docker, COPR, PPA, and OBS). The PPA, COPR, and OBS jobs only confirm submission. Verify the remote build status for every series/chroot/architecture on Launchpad, COPR, and OBS.

## Automated Release Workflow

The release process runs via [`.github/workflows/release.yml`](.github/workflows/release.yml):

**Triggers:**
- Pushing a tag matching `v[0-9]+.[0-9]+.[0-9]+` (for example, `v1.7.0`)
- Manual workflow dispatch on a release tag

**What it does:**
1. **Builds cross-platform binaries:**
   - Linux: x64, ARM64, ARMv7, plus static x64 and ARM64 archives
   - Android: static archives for supported architectures
   - macOS: Intel (x64) and Apple Silicon (ARM64)
   - Windows: 64-bit and 32-bit, plus an ARM64 ZIP

2. **Creates installer packages:**
   - **Linux:** DEB packages (amd64, arm64, armhf) and RPM packages (x86_64, aarch64)
   - **macOS:** DMG installers with app bundles (supports code signing/notarization if secrets configured)
   - **Windows:** signed MSI installers (64-bit and 32-bit)

3. **Extracts release notes:**
   - Automatically parses `CHANGELOG.md` to extract the version-specific section
   - Falls back to auto-generated notes if no changelog entry is found

4. **Creates GitHub release:**
   - Creates a draft release with the tag name as title
   - Attaches all binaries and installer packages
   - Uses extracted changelog content as release notes

5. **Publishes the workspace to crates.io** (via
   [`.github/workflows/publish.yml`](.github/workflows/publish.yml), after the
   GitHub release is published): the five crates are published in dependency
   order (`rustnet-core` → `rustnet-capture` → `rustnet-host` →
   `rustnet-sandbox` → `rustnet-monitor`), waiting for each to appear in the
   index before publishing a dependent. The step is idempotent (it skips any
   `crate@version` already on crates.io), so a re-run after a partial failure
   is safe. The library crates use the `[workspace.package]` version; the
   binary uses its `[package]` version.

## Important: Never Move a Tag After Release

**Never force-push or move a tag after the release pipeline has started.** Moving a tag
causes GitHub to regenerate source tarballs with different SHA checksums, which breaks
every downstream package manager that already cached the original checksums:

- **AUR/Homebrew/Chocolatey**: checksum verification failures for end users
- **Launchpad PPA**: rejects uploads with the same version but different file contents
- **crates.io**: already published and cannot be re-published with the same version

If a fix is needed after tagging, **create a patch release** (e.g., `v1.1.1`) instead.

## Backfilling Assets on an Existing Release

If a release is missing an asset (for example a static build failed to upload),
dispatch the release workflow on that tag:

```bash
release_tag=v1.7.0 # example: replace with an existing tag that has the backfill guards
gh workflow run release.yml --ref "$release_tag" -f skip_downstream=true
```

GitHub runs the `release.yml` stored at the selected tag, so this applies to
tags containing the backfill guards. The v1.6.0 tag and earlier tags do not
have them; for those, build the missing asset locally and upload it with
`gh release upload`.

Only missing assets are uploaded. Assets already on the release are kept, because
Chocolatey, Scoop, and the AUR binary package pin checksums of the published
files. Set `overwrite_assets=true` only when the existing files are known to be
broken and the downstream packages will be updated afterwards.

For signed Windows releases, the upload first checks that the ZIP and MSI
which will remain on the release contain byte-identical executables for each
architecture. A partial backfill may fail this check because signing again
changes the executable bytes. If it fails, recover the original missing asset
from the signing run's artifacts (retained for seven days), or package the
missing asset using the existing verified signed executable without signing
that executable again. Verify the signature, version, architecture and matching
executable hash before manually uploading the missing asset without clobbering.
Do not overwrite published Windows assets just to make the check pass; their
checksums are pinned by WinGet, Chocolatey and Scoop. Do not run manual asset
uploads concurrently with the release workflow.

## Release Checklist

Before pushing the tag, ensure:

- [ ] Pre-release checks pass: `./scripts/pre-release-check.sh x.y.z`
- [ ] Test Platform Builds workflow passes for all platforms (including static)
- [ ] Binary version updated in `Cargo.toml` `[package]` (not `[workspace.package]` unless bumping the library crates)
- [ ] Version number updated in `rpm/rustnet.spec` (line 5: `Version: x.y.z`; line 6: `Release: 1%{?dist}`)
- [ ] `Cargo.lock` updated (via `cargo build`)
- [ ] `CHANGELOG.md`: `[Unreleased]` renamed to `## [x.y.z] - YYYY-MM-DD`, a fresh empty `[Unreleased]` added, comparison links updated
- [ ] Documentation-version labels and release links updated in `README*.md`, `USAGE*.md`, `INSTALL*.md`, `SECURITY*.md`, and `ARCHITECTURE*.md`, preserving language and target file
- [ ] README highlights, GIF, and screenshots verified against the release being tagged
- [ ] Shipped features' unreleased labels replaced with their first release version in each existing translation; Windows/Npcap instructions and older-version notes reviewed
- [ ] Workspace tests pass (`cargo test --workspace`, included in the pre-release checks)
- [ ] Changes committed to main branch
- [ ] Git tag created and pushed

After GitHub Actions completes:

- [ ] Verify build and installer jobs succeeded, then confirm the release is published with all expected assets
- [ ] Verify all platform binaries built successfully
- [ ] Verify all installer packages created (DEB, RPM, DMG, MSI)
- [ ] Verify Docker image pushed to ghcr.io (`x.y.z`, `x.y`, `x`, `latest`)
- [ ] Verify all five crates published to crates.io (`rustnet-monitor`, `rustnet-core`, `rustnet-capture`, `rustnet-host`, `rustnet-sandbox`) and docs.rs built
- [ ] Review automatically extracted release notes
- [ ] Open the documentation-version links and confirm they resolve to the new tag and the correct language
- [ ] Verify Ubuntu PPA builds succeeded and published for all supported series and architectures (including `resolute/amd64v3`) at https://launchpad.net/~domcyrus/+archive/ubuntu/rustnet/+packages
- [ ] Verify Fedora COPR builds succeeded across all chroots at https://copr.fedorainfracloud.org/coprs/domcyrus/rustnet/builds/
- [ ] Verify openSUSE OBS builds succeeded for both `openSUSE_Tumbleweed` (x86_64) and `openSUSE_Factory_ARM` (aarch64) at https://build.opensuse.org/package/show/home:domcyrus:rustnet/rustnet
- [ ] Verify AUR `rustnet-bin` updated at https://aur.archlinux.org/packages/rustnet-bin
- [ ] Verify Homebrew Core formula PR opened/merged at https://github.com/Homebrew/homebrew-core/pulls?q=is%3Apr+rustnet (and, while still active, the soft-deprecated tap at https://github.com/domcyrus/homebrew-rustnet)
- [ ] Verify Chocolatey package updated and approved at https://github.com/domcyrus/rustnet-chocolatey and https://community.chocolatey.org/packages/rustnet
- [ ] Verify WinGet PR opened/merged at https://github.com/microsoft/winget-pkgs/pulls?q=is%3Apr+domcyrus.RustNet
- [ ] Verify Scoop manifest auto-updated at https://github.com/ScoopInstaller/Main/blob/master/bucket/rustnet.json
- [ ] Verify FreeBSD build published at https://github.com/domcyrus/rustnet-bsd/releases
- [ ] Announce release (if applicable)

## Maintenance: New Ubuntu and Fedora Releases

This is an occasional task, not part of every release. When a new Ubuntu interim or LTS, or a new Fedora release, is published and we want RustNet packages to ship for it:

1. **Ubuntu PPA**: add the new codename to the matrix in [`.github/workflows/ppa-release.yml`](.github/workflows/ppa-release.yml) (the `set-matrix` job's `releases=[...]` list and the `workflow_dispatch` choice options). Pin `rustc` and `cargo` packages that meet the `rust-version` floor in `Cargo.toml`; the workflow currently uses versioned 1.89 packages for Jammy and Noble and 1.91 for Resolute. Reference: issue [#254](https://github.com/domcyrus/rustnet/issues/254) added Ubuntu 26.04 (Resolute) support.
2. **Fedora COPR**: add the new chroot in the COPR project settings at [https://copr.fedorainfracloud.org/coprs/domcyrus/rustnet/edit/](https://copr.fedorainfracloud.org/coprs/domcyrus/rustnet/edit/). The chroot list is managed in the COPR UI, not in this repo.
3. Trigger a `workflow_dispatch` of `Release to Ubuntu PPA` for the new codename to verify the build before relying on it from the next tagged release.

Conversely, when an older Ubuntu series is no longer worth supporting (no usable versioned toolchain, or end of life), remove it from the same two locations and update [INSTALL.md](INSTALL.md) and [debian/README.md](debian/README.md) to match.

## Versioning

RustNet follows [Semantic Versioning (SemVer)](https://semver.org/):

- **MAJOR** version for incompatible API changes
- **MINOR** version for backward-compatible functionality additions
- **PATCH** version for backward-compatible bug fixes

Examples:

- `v0.1.0` → `v0.1.1` (bug fixes)
- `v0.1.1` → `v0.2.0` (new features)
- `v0.2.0` → `v1.0.0` (major changes, API stability)
