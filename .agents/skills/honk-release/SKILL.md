---
name: honk-release
description: Use to prepare a honk release and follow the maintainer's tag and publication sequence.
---

Read first: `AGENTS.md` and `.agents/rules/release.md`; then `.github/workflows/release.yml`.

> **Branch invariant (`atpd-project/honk`)**: **`main` is reserved exclusively for syncing with `upstream/main`. NEVER merge fork PRs into `main`, push release commits to `main`, or tag releases from `main`. All fork releases target `dev` (or the active fork release base branch such as `android` when explicitly requested).**

Publication belongs to the maintainer. Contributors can prepare the notes without publishing.

## Steps

1. Merge the release PR (containing the collected `CHANGELOG.md` dated section, `### Performance Highlights`, and matching `[workspace.package] version` in `Cargo.toml`) into **`dev`**. Never push or fast-forward `dev` onto `main`.
2. Wait for the full `dev` branch CI (`.github/workflows/ci.yml` on `dev`, including `Build shared eBPF objects` / `ci-honk-ebpf`), E2E, and benchmark gates to pass green **before** tagging. Releases must follow a completed full CI run so `build.yml` reuses `ci-honk-ebpf` instead of recompiling eBPF in the release workflow.
3. Follow the version and changelog preparation rules in `.agents/rules/release.md`, "Release process (standing convention)". Tag the tested, green **`dev`** tip (`TZ=Asia/Tokyo git -c tag.gpgSign=false tag -a v<version> -m "Release v<version>" <dev-sha>`) only after `CHANGELOG.md` contains the dated release section and passes `.github/ci/test-changelog.sh` and `.github/ci/test-release-*.sh`.
4. Pushing `refs/tags/v<version>` triggers `.github/workflows/release.yml`, which downloads `ci-honk-ebpf` from the preceding full CI run, runs `build-all` (Linux server `.deb` + static musl tarballs, Linux gateway musl tarballs, Windows x86_64 `release-perf` zip, Android arm64 tarball) and `e2e-gate`, renders pure-English release notes via `.github/ci/render-release-body.py`, and publishes the GitHub Release (`prerelease: true` for `-alpha`/`-beta`/`-rc`).
5. Once `.github/workflows/release.yml` finishes, verify the published GitHub Release page shows the rendered English `Performance Highlights` / `CHANGELOG.md` notes and every expected asset + `SHA256SUMS`.

## Checklist

- [ ] `main` remains untouched at `upstream/main` (reserved for upstream sync).
- [ ] The release PR is merged into `dev`, and CI + E2E / benchmark gates for the release code and changelog are green.
- [ ] The tag's base version matches `Cargo.toml`, and its exact version has a dated `CHANGELOG.md` section passing `test-changelog.sh`.
- [ ] Annotated tag `v<version>` (`TZ=Asia/Tokyo`) was created on the merged `dev` tip and pushed to `origin`.
- [ ] `.github/workflows/release.yml` succeeded and published the Release with rendered English notes, `.deb` packages, platform archives, and `SHA256SUMS`.
