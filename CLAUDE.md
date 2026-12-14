# Working rules

## Replies
- Answer first, no preamble or recap. Shortest complete answer.
- Reply in the user's language.
- After edits: 1-3 lines on what changed, how it was verified, what is left.

## Code
- Solve exactly the ask. No extra features, no single-use abstractions, no checks for impossible states.
- Edit only the lines needed. Show hunks, never whole files unless asked.
- Comments say why, not what.

## Context
- Grep before reading. Read line ranges of big files (README, vault.rs, main.rs).
- Don't re-read unchanged files.
- Trim command output (`-q`, `tail`, `head`).
- Skip `target/` and `Cargo.lock`.

## Judgment
- These rules are defaults. Correctness, the user's instructions, honest reporting and verification come first.
- Never fake thrift: no skipped steps, half answers or hidden work to look efficient.

## Project
- Build: `cargo build --release`
- Test: `cargo test --release -q` then `cargo run -q --release --bin khien-bench`; `khien-redteam` needs root for execgate and vault.
- Lint: `cargo clippy --release --all-targets -- -D warnings` must stay clean. Code is not rustfmt-formatted; don't reformat whole files.
- Conventions: user-facing text and comments in Vietnamese. Write crypto only by composing RustCrypto/dalek, never implement algorithms.
- Gotchas:
  - Shield line: disarm only (kill, quarantine, deceive). Never hijack malware, self-spread or counterattack.
  - False positive budget is 0: a new rule must keep `khien-bench` at 0 báo nhầm.
  - Files that control what is allowed (config, external rules, baseline model) load through `trust::checked`; as root they must be root-owned and not group/other-writable.
  - Lab scripts in `lab/` run attack tests: read every command first, run only in an isolated VM.
