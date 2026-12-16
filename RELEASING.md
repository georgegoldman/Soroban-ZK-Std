# Releasing Soroban-ZK-Std

This document describes the versioning policy, release process, and how Git tags map to crate versions for the Soroban-ZK-Std workspace.

## Versioning Policy

### Semantic Versioning

All crates in this workspace follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html):

- **MAJOR** version for incompatible API changes
- **MINOR** version for backwards-compatible functionality additions
- **PATCH** version for backwards-compatible bug fixes

### Pre-1.0 Versions

Since the workspace is currently in the `0.x.y` range:

- **MINOR** version bumps indicate breaking changes (equivalent to MAJOR in post-1.0)
- **PATCH** version bumps indicate backwards-compatible changes (features or fixes)

### Crate Version Independence

Each crate in the workspace is versioned independently. A release may update one, several, or all crates. The versions of crates within a single release do not need to be identical.

Current crate versions (as of this writing):

| Crate | Version | Description |
|-------|---------|-------------|
| `soroban-zk-core` | 0.1.0 | Pure cryptographic primitives (no_std) |
| `soroban-zk-std` | 0.1.4 | Soroban integration, host functions, ZkContract |
| `soroban-zk-macros` | 0.1.0 | Procedural macros for SnarkJS VK embedding |
| `soroban-zk-cli` | 0.1.0 | Developer CLI (not published to crates.io) |

## Tag-to-Crate Mapping

### Tag Format

Git tags follow the pattern: `crate-name-vX.Y.Z`

Examples:
- `soroban-zk-core-v0.1.0`
- `soroban-zk-std-v0.1.5`
- `soroban-zk-macros-v0.1.1`

### Rationale

Using crate-prefixed tags allows:
1. Independent versioning of each crate
2. Clear traceability from tag to published crate
3. Selective releases (update only changed crates)
4. Compatibility with `cargo publish` workflows that expect tag-to-version mapping

### Workspace-Level Tags

For convenience, a workspace-level tag `vX.Y.Z` may be created when all crates are released together with the same version. This is optional and does not replace crate-specific tags.

## Release Checklist

### Pre-Release

- [ ] **CHANGELOG updated**: All changes since the last release are documented in `CHANGELOG.md` under the `[Unreleased]` section, categorized as Added/Changed/Deprecated/Removed/Fixed/Security.
- [ ] **Version bumps**: Each crate being released has its version updated in its `Cargo.toml`.
- [ ] **Dependencies updated**: If a crate depends on another workspace crate, its dependency version requirement is updated (e.g., `soroban-zk-std` depending on `soroban-zk-core = "0.1.1"`).
- [ ] **CI passes locally**: Run `make ci-rust` and ensure all checks pass (security scan, fmt, clippy, tests, WASM size).
- [ ] **Docs build**: Run `make docs-check` to verify the documentation site builds.
- [ ] **No uncommitted changes**: Working tree is clean except for version bumps and CHANGELOG.

### Release Execution

For each crate being released:

1. **Update version in Cargo.toml**
   ```toml
   # crates/soroban-zk-core/Cargo.toml
   version = "0.1.1"
   ```

2. **Update workspace dependency references** (if applicable)
   ```toml
   # Root Cargo.toml [workspace.dependencies]
   soroban-zk-core = { version = "0.1.1", path = "./crates/soroban-zk-core" }
   ```

3. **Commit changes**
   ```bash
   git add crates/soroban-zk-core/Cargo.toml Cargo.toml CHANGELOG.md
   git commit -m "chore(soroban-zk-core): release v0.1.1"
   ```

4. **Create and push tag**
   ```bash
   git tag soroban-zk-core-v0.1.1
   git push origin soroban-zk-core-v0.1.1
   ```

5. **Publish to crates.io** (for publishable crates)
   ```bash
   cd crates/soroban-zk-core
   cargo publish
   ```

6. **Update CHANGELOG**: Move the `[Unreleased]` entries to a new version section with date and compare link.

### Post-Release

- [ ] **GitHub Release**: Create a GitHub Release from the tag with changelog notes.
- [ ] **Announce**: Post in Telegram/discord with highlights.
- [ ] **Bump dependencies**: Downstream consumers should update their `Cargo.toml`.

## Automation Notes

### CI/CD Integration

The repository does not currently have automated publishing workflows. All releases are manual. When adding automation:

1. Use `cargo-workspaces` or similar tooling for multi-crate publishes
2. Require manual approval for crates.io publishes
3. Ensure tags are signed (GPG) for supply-chain integrity

### Version Bumping Script

A helper script for version bumps may be added in the future. For now, manual edits are preferred for clarity and auditability.

## Troubleshooting

### Tag Already Exists

If a tag exists locally but not remotely:
```bash
git tag -d soroban-zk-core-v0.1.1
git push origin :refs/tags/soroban-zk-core-v0.1.1
```

### Publish Fails

If `cargo publish` fails due to a version already existing on crates.io:
1. Verify the version in `Cargo.toml` is correct
2. Check if the crate was already published
3. If needed, yank the version: `cargo yank --vers 0.1.1` (last resort)

### Dependency Resolution

After publishing, run `cargo update` in the workspace to ensure `Cargo.lock` reflects published versions.

## Related Files

- `CHANGELOG.md` — Keep-a-Changelog formatted history
- `CONTRIBUTING.md` — Contribution guidelines including PR process
- `Cargo.toml` (root) — Workspace configuration and dependency versions
- `crates/*/Cargo.toml` — Individual crate metadata

## Questions?

- Community: <https://t.me/SorobanZKStd>
- Security: See [SECURITY.md](SECURITY.md) for vulnerability reporting