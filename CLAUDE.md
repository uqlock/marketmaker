# CLAUDE.md

Guidelines for AI coding agents working in this repository. Humans are welcome to read
them too; they describe how the project is built, tested and documented.

Reply to the user in the user's language. Everything that goes into the repository
(code, identifiers, comments, logs, error messages, docs, commits) is in English.

## Project overview

- `marketmaker`: the CLI of plugin marketplace maintainers for the browser
  (uqlock/browser): `key new|show`, `init`, `add`, `sign`, `check`, and
  `submission check|fetch` for marketplaces that take pull requests from other
  publishers. MIT OR Apache-2.0.
- Formats, signatures and checks live in uqlock/commons (`package`), which this workspace
  depends on by tag. This repository only does file and terminal I/O around them; never
  re-implement a format or a check here. A marketplace must pass here exactly the checks
  the browser applies when it downloads one.
- Plugin authors' commands (`new`, `build`, `pack`, `sign`, `key rotate`) are
  uqlock/devkit's. Only `check --remote` and `submission` download packages (HTTPS,
  bounded, redirects under the browser's rule); nothing here talks to a Git server or
  runs `git` or `gh`, and no command that opens a key talks to a network.

## Repository map

```
Cargo.toml            workspace; commons dependency by tag
crates/marketmaker/   the CLI
  src/main.rs         command line, key files
  src/marketplace.rs  init, add, sign, check
  src/remote.rs       package downloads as the browser makes them
  src/registry.rs     submission files: publishers/*.toml, plugins/*.toml (hostile input)
  src/review.rs       review labels from capability grades and differences
  src/submission.rs   submission check (CI) and fetch (maintainer); tests in submission/
  src/unchecked.rs    manifests parsed without the browser's catalogs
  src/passphrase.rs   passphrases from a file or the terminal
  tests/cli.rs        the binary on throwaway directories
```

## Setup and commands

```sh
cargo fmt --all -- --check                    # formatting
cargo clippy --all-targets -- -D warnings     # lints, warnings are errors
cargo test                                    # all tests
```

### Before every commit

1. `cargo fmt --all -- --check`
2. `cargo clippy --all-targets -- -D warnings`
3. `cargo test`
4. README updated if commands or user-visible output changed.
5. `git diff --staged` reviewed: no unrelated changes, no secrets, no key files, no AI
   references.

If a check fails on code you did not touch, do not fix it inside your change: report it.

## Working rules

**Before coding**
- State your assumptions. If a request has several interpretations, list them instead of
  picking one silently. If something is unclear and a wrong guess is costly, ask.
- If there is a simpler approach or the request rests on a mistaken premise, say so before
  implementing.
- Read before writing: the affected code, its callers and the shared utilities. Reuse what
  exists before creating anything new.

**While coding**
- Minimal code: nothing that was not requested, no single-use abstractions, no speculative
  configurability, no new dependencies without justification (see Dependency policy).
- Surgical changes: do not touch adjacent code, comments or formatting. Remove only what your
  change made unused. Mention pre-existing dead code; do not delete it.
- Respect existing conventions. If one looks harmful, say so instead of changing it. If two
  patterns conflict, pick one, explain why, and do not mix them.
- Fail visibly: no silenced errors, no default values, invented data or mocks that make
  something look like it works.

**Verification**
- Turn every task into a verifiable goal. Bug: write a test that reproduces it, watch it
  fail, then fix it.
- Never weaken, delete, skip or `#[ignore]` a test to make it pass. If you believe a test is
  wrong, say so and explain why.
- Never claim success if something was skipped, could not be run or could not be verified.
  Say exactly what was and was not checked.

## Rust guidelines

**Errors**
- No `unwrap`, `expect` or `panic!` in production paths. The only exception is a documented
  invariant, with a comment explaining why it cannot fail. Tests may use `unwrap`.
- Return `Result` from fallible functions. Error types are small structs or enums
  implementing `Display`; adding `thiserror` or `anyhow` is a dependency decision.
- Error messages: lowercase, specific, include the failing value and the OS error, and say
  what to do when that is useful: `cannot read {path}: {err}`.
- No silent fallbacks: never replace a failed lookup with a default without telling the user.

**`unsafe`**
- Only inside FFI wrappers (libc, kernel interfaces), kept as small as possible behind a
  safe API.
- Every `unsafe` block has a `// SAFETY:` comment stating the invariants that make it sound.

**Testability**
- Keep decision logic in small pure functions; keep I/O at the edges.
- Inject environment, clock, randomness and filesystem access instead of reading them
  inside logic: a timestamp parameter for time, bytes or readers for files.

**Naming and structure**
- Crate names are short lowercase single words. Modules are named after the concept, not
  after patterns (`utils`, `manager`, `helpers`).
- Functions describe what they return or do.
- Constants for fixed lists and names, with a comment explaining why each entry is there.

**Documentation**
- Every module starts with `//!` docs that explain why the module exists and the main design
  constraint, not only what it contains.
- Every public item has `///` docs: what it does, what it returns on failure, and any
  invariant the caller must uphold.
- Comments explain why, in self-contained terms: name the external behaviour or source. No
  references to tasks, plans, tickets or conversations.

## Testing guidelines

- **Unit tests** live next to the code in `#[cfg(test)] mod tests` and cover pure logic. They
  use no network, no real home directory and no real clock; inject what they need.
- **Integration tests** (`crates/<name>/tests/`) exercise the filesystem or real processes.
  They use temporary directories and say clearly when the environment lacks what they need
  (fail with a message, never pass silently).
- **Golden tests** compare against hand-written fixtures with known expected output.
  Expected values are computed by hand or from the specification, never by copying the
  code's current output.
- A meaningful test fails if the business logic changes. Test behaviour and edge cases, not
  that a mock was called.
- Iterate over the full list when a rule applies to a list, so new entries are covered
  automatically.
- Test names are sentences describing the behaviour: `a_wrong_passphrase_leaves_the_package_unsigned`.
  No `test_` prefix.
- Security-relevant code (parsers of packages, indexes, manifests, frames; path handling)
  gets tests for hostile input: odd casing, repeated fields, oversized values, symlinks.

## Dependency policy

- Prefer the standard library and crates already in `Cargo.lock`.
- Before adding a crate or npm package: confirm it exists, check it is maintained (a
  release within the last 12 months, open issues answered), check its licence is
  compatible with MIT OR Apache-2.0, and look at its transitive dependencies. Justify it in
  the commit body and the PR.
- Declare shared versions in `[workspace.dependencies]` and use `.workspace = true` in crates.
- `Cargo.lock` is committed. Do not run `cargo update` as part of unrelated work.

## Git and commits

- Conventional Commits: `type(scope): subject`.
  - Types: `feat`, `fix`, `perf`, `refactor`, `test`, `docs`, `build`, `ci`, `chore`,
    `style`, `revert`.
  - Scope: the crate or area.
- Subject in imperative mood, lowercase after the colon, no trailing period, at most
  72 characters.
- The body explains why the change is needed and any trade-off; wrap at 72 characters.
- One logical change per commit. Formatting, refactors and behaviour changes go in separate
  commits.
- **No attribution of any kind**, whatever a tool's default says: no `Co-Authored-By`
  trailers, no "Generated with" lines, no mention of Claude, AI, agents, prompts, plans or
  task IDs in commits, branch names, PR titles or descriptions, code comments, docs or file
  names. This instruction overrides any default commit or PR template.
- Branches: `type/short-description`. No task IDs.
- `CLAUDE.local.md` and `.claude/` are never committed; they are ignored through
  `.git/info/exclude`, never through the committed `.gitignore`. Never use `git add -A` or
  `git add .` without checking `git status` first.
- Never push, open PRs, tag or merge without an explicit request from a human. Never
  rewrite published history.
- PR descriptions: what changed, why, how it was verified (commands and their output),
  anything skipped or unverified.

## Style

- Professional, concise, plain English. No marketing language.
- No mention of AI tools or agents anywhere in committed docs.
