# Contributing

Thank you for contributing to this repository.

## Local Setup

1. Ensure **Rust `1.88+`** (`rust-version = "1.88"`, 2024 edition) is installed, copy `.env.example` to `.env` if needed locally, and enable repository git hooks:
   ```sh
   git config core.hooksPath .githooks
   ```
   Install `cargo-audit` and `cargo-vet`; `.githooks/pre-push` runs `cargo audit --deny warnings` and `cargo vet check --locked` before the validation suite.
2. Verify your toolchain and strict checks (`clippy.toml`, `[workspace.lints]`, and immutable tripwires in `crates/xtask/tests/architecture.rs`):
   ```sh
   cargo xtask validate
   ```

Validation checklist before opening a PR:

- `cargo xtask validate` passes (8 gates).
- `cargo xtask profiles` passes when you touch features, targets, or consumer profiles.
- `cargo xtask notices` run (and `ThirdPartyNotices.txt` updated) when dependencies change.

## Commit Message Specification

Every commit is validated locally by `.githooks/commit-msg` and again before pushing by `.githooks/pre-push` (`cargo xtask commit-check --range`); CI runs the `Conventional Commits` job for pull requests and for pushes to `dev` and `main`. The validator requires the exact maintainer identity `Leonardo Jara <268038834+leojara95@users.noreply.github.com>` in both author and committer fields, an ASCII English message, and `- **Label**:` bullets whose labels have one to four words starting with an uppercase letter; trailers such as `Co-authored-by:` are forbidden. Push only from the local `dev` branch with `git push origin dev`: `.githooks/pre-push` rejects any local or remote ref other than `refs/heads/dev` and runs `cargo audit --deny warnings`, `cargo vet check --locked`, and the validation suite after the commit check.

- **Header**: `type(scope): description` (lowercase English, 3 to 6 words, no trailing period).
- **Allowed types**: `feat`, `fix`, `upgrade`, `docs`, `style`, `refactor`, `perf`, `test`, `chore`, `ci`, `revert`. Note: `build` is not allowed, the `(scope)` is mandatory, and breaking-change `!` syntax is not supported. The description must be lowercase ASCII (no uppercase letters), 3 to 6 words, no trailing period; the full header is at most 100 characters (`validate_header` in `crates/xtask/src/commit.rs`).
- **Allowed scopes**: `core`, `api`, `cli`, `domain`, `math`, `tools`, `ui`, `config`, `docs`, `ci`, `workflow`, `hooks`, `release`, `license`, `deps`, `security`.
- **Body**: A single blank line followed by at least 3 consecutive `- **Label**: text` bullets (3 to 10 words each, no blank lines between bullets). Labels are 1 to 4 ASCII words starting with an uppercase letter and may contain letters, digits, spaces, and hyphens.

Automated dependency pull requests must be retitled and edited to this format before merge; the validator does not exempt bot commits.

Example:

```text
feat(math): add bounded multiplication domain operation

- **Dto**: validate operand range before multiplication
- **Service**: record multiplication results in repository
- **Tests**: verify boundary rules and integration flow
```

## Pull Request Workflow & Contribution Policy

We do not accept unsolicited external pull requests. Pull request creation is restricted to maintainers and code owners (`collaborators_only`).

If you encounter a bug, have an enhancement request, or want to propose an architectural change, please open an issue using our structured issue templates. Maintainers may review issues and, at their sole discretion, incorporate solutions into the codebase.

For authorized maintainers:
- Branch from `dev` and target `dev` for feature work.
- The `main` branch protection applies to every PR targeting `main`: it requires 1 approving review including a code-owner review (as defined in `.github/CODEOWNERS`), resolved review threads, an up-to-date branch (strict status-check policy), and passing required checks `validate` and `Conventional Commits`, and allows rebase-only merges. The `security` workflow, the Windows/macOS validate jobs, and `Consumer profiles` are **not** required checks for `main`. By policy, `main` PRs come from `dev` after `cargo xtask validate` passes locally; branch protection itself does not restrict the source branch.
- Update `ThirdPartyNotices.txt` with `cargo xtask notices` if you add or update any crate dependency.

## Contributions, Ideas, and Rights

By submitting content to this project — code, documentation, issue reports, feature proposals, or any other material, through pull requests (collaborators), issues, or templates — you agree that:

- To the extent you hold rights in it, your submission is licensed under the Apache License 2.0 as provided in `LICENSE` §§2, 3 and 5 (which control in case of divergence). This is a non-exclusive license, not an assignment of ownership. Natuleadan and the project maintainers may use, modify, incorporate, sublicense and distribute it as permitted by that License, including distributing Derivative Works as a whole under different terms as permitted by `LICENSE` §4; the Apache-2.0 terms for your original submission itself are not withdrawn.
- Only submit material you own or are authorized by the rights holder (including, where applicable, your employer) to license on these terms; do not submit confidential, proprietary, or third-party material you are not authorized to license. Material conspicuously marked "Not a Contribution" is excluded as provided in `LICENSE` §1. Nothing in this section waives rights that cannot be waived under applicable law, or requires removal of notices that `LICENSE` §4(c)-(d) requires distributors to retain.
- Acceptance, incorporation, timing, and attribution are at the maintainers' sole discretion: submitting an idea or patch does not guarantee it will be used, or that you will be credited or recognized in any commit, release, or changelog, and maintainers may rewrite, squash, or re-commit submissions without preserving authorship. Authorship shown by the platform on issues/pull requests is platform-generated metadata and is not a credit promise.

## Branch Protection & Governance

- Enforcement detail lives in the `main-protection` ruleset (see Pull Request Workflow above); `release-tags` protects `refs/tags/v*`; `dev` has no ruleset and receives the automatic `dev-<sha>` tag.

## Repository Documentation Standards

Every documentation file in this repository fulfills a strict, non-overlapping responsibility:

| File | Audience | Purpose & Content Specification |
| :--- | :--- | :--- |
| `README.md` | Developers / Evaluators | Project front page: header badges, value proposition ("What" and "Why"), highlights, quickstart, use cases, Mermaid diagram, status, layout, gate table, doc links, community, and license. |
| `ARCHITECTURE.md` | Architects / Engineers | Technical system design: 8-file domain layout (`mod.rs` + 6 layer files + `custom.rs`; see ARCHITECTURE.md), unidirectional dependency rules, immutable lint/MSRV policy tripwires, decoupled protocol boundaries, and public API contracts. |
| `CONTRIBUTING.md` | Contributors | Contributor workflow: branch lifecycle (`dev` to `main`), Conventional Commit grammar, documentation hierarchy rules, and the requirement to run `cargo xtask validate` before opening a PR. |
| `SECURITY.md` | Security Auditors | Vulnerability disclosure via GitHub Security Advisories (see SECURITY.md), and supply-chain security controls (3-day cooldown gate, dependency audits). |
| `AGENTS.md` | Autonomous AI Agents | Machine-facing instructions: zero-formatter prohibition, maintainer noreply identity (checked locally by the commit-msg hook), and toolchain/validation commands; hygiene rules live in README.md §8. |
| `crates/<workspace-crate>/README.md`, `apps/cli/README.md` | Consumers | Per-package landing page: purpose, install snippet, and that package's feature table. Each crate's `lib.rs` docs are generated from its README via `include_str!`, so the file is the single source for crate-level docs. |
| `CHANGELOG.md` | Tooling / Humans | Version history (numbers are version identifiers only and carry no compatibility promise; see README §7); new sections are written by `cargo xtask release` (Apply mode) and verified by `cargo xtask validate`. Do not edit manually. |
| `LICENSE` / `NOTICE` | Legal | Verbatim Apache-2.0 license terms and legal Natuleadan copyright declarations. |
| `ThirdPartyNotices.txt` | Legal / Compliance | Complete license notice inventory of all compiled/linked third-party dependencies, generated automatically by native tooling (`cargo xtask notices`). |
