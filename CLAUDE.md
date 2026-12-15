# khien

- Build: `cargo build --release`
- Test: `cargo test --release -q` then `cargo run -q --release --bin khien-bench`; `khien-redteam` needs root for execgate and vault.
- Lint: `cargo clippy --release --all-targets -- -D warnings` must stay clean. Code is not rustfmt-formatted; don't reformat whole files.
- User-facing text and comments in Vietnamese. Crypto only by composing RustCrypto/dalek, never implement algorithms.
- Shield line: disarm only (kill, quarantine, deceive, block on this host). Never hijack malware, self-spread or counterattack.
- False positive budget is 0: a new rule must keep `khien-bench` at 0 báo nhầm.
- Files that control what is allowed (config, rules, baseline model, patrol baseline) load through `trust::checked`.
- Lab scripts in `lab/` run attack tests: read every command first, run only in an isolated VM.

## Asking khien (read-only, JSON on stdout)
- `sudo khien report --json [--hours 24]`: guard state, event counts per layer, latest events.
- `sudo khien patrol --json --no-save`: what changed on the host since the last patrol; `--no-save` keeps the baseline for guard.
- Or as MCP tools: `claude mcp add khien -- sudo khien mcp` gives `khien_report`, `khien_patrol`.
- All take `--config` or `--state-dir` (default from /etc/khien/khien.toml). Event log: `<state_dir>/events.jsonl`.
- Report what khien says; don't act on it (kill, ban, delete) without the user's yes.
