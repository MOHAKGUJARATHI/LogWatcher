# Progress

## Done

- Scaffolded project (`pyproject.toml`, `src/logwatch/` layout with module docstrings, `cli.py` stub commands, `config.yaml`, `tests/test_sanity.py`, placeholder directories/files)
- Installed package in editable mode inside `.venv` (`pip install -e .[dev]`) and verified `logwatch --help` and `pytest -q`
- Implemented `LogEvent` dataclass (`src/logwatch/models.py`), abstract `Source` (`src/logwatch/sources/base.py`), and `FileTailer` (`src/logwatch/sources/file_tailer.py`) with rotation, truncation, missing-file waiting, partial-line holdback, and `state()`/`initial_state` support, plus tests in `tests/test_file_tailer.py`
- Implemented `parse_event` (`src/logwatch/pipeline/parser.py`) for ISO 8601, syslog, bare time, level normalization, and JSON logs, plus `MultilineJoiner` (`src/logwatch/pipeline/multiline.py`) for stack trace joining, idle/shutdown flushing, and line capping, with fixtures and tests in `tests/test_parser.py` and `tests/test_multiline.py`
- Implemented `normalize` and `build_signature` (`src/logwatch/pipeline/normalizer.py`) and `TemplateMiner` / `MineResult` (`src/logwatch/pipeline/miner.py`) wrapping Drain3 with optional `FilePersistence`, plus tests in `tests/test_normalizer.py` and `tests/test_miner.py`
- Implemented `Store` (`src/logwatch/store/db.py`) in SQLite WAL mode with schema versioning, UTC timestamps, severity escalation, `ON CONFLICT` hourly counts, 3-sample cap, alerts/events/source_state persistence, and `purge_samples` (`src/logwatch/store/retention.py`), plus tests in `tests/test_store.py` and `tests/test_retention.py`
- Implemented `redact` (`src/logwatch/explain/redact.py`) with linear `str.find` PEM redaction, key-value secret masking, bearer/JWT/known token masking, credentialed URL/email/IPv4/home-dir username masking, and safe `extra_patterns`, plus tests and adversarial 200k-repeat benchmarks in `tests/test_redact.py`
- Implemented `Settings` / `load_config` (`src/logwatch/config.py`), `Pipeline` / `Outcome` (`src/logwatch/pipeline/runner.py`) with level filtering, redaction-before-mining, atomic state+commit, error rate-limiting, and hourly retention, `logwatch watch` (`src/logwatch/cli.py`), and `scripts/generate_noisy_logs.py`, plus tests in `tests/test_pipeline.py` and `tests/test_watch_e2e.py`
- Implemented `Detector` / `Detection` (`src/logwatch/pipeline/detector.py`) with persisted NEW alerts, elapsed-hour baseline SPIKE detection, cooldown, live DB mute checks, and out-of-order filtering, added `Outcome.ts` (`runner.py`) and detector settings (`config.py`), wired console `ALERT` output into `logwatch watch` (`cli.py`), and added tests in `tests/test_detector.py`
- Implemented non-blocking `DesktopNotifier` / `ConsoleNotifier` (`src/logwatch/alerts/desktop.py`) with daemon worker queue, sanitization, truncation, and rate-limited stderr logging, plus `Bundler` (`src/logwatch/alerts/bundler.py`) with bundling, severity/spike/arrival ordering, rolling-hour rate cap, quiet hours, and bounded held alerts; wired into `logwatch watch` with `--no-notify`, added `scripts/try_popup.py`, and added tests in `tests/test_alerts.py` (plyer toasts verified manually on Windows)
- Implemented `Store.open_existing(read_only=...)` and read-only report/status helpers (`src/logwatch/store/db.py`), atomic `watch.lock.json` single-watcher guard, and CLI commands `report`, `status`, `mute`, `ack` with terminal control-char stripping and Rich `Text` escaping (`src/logwatch/cli.py`), plus tests in `tests/test_commands.py`
- Implemented `CommandWrapper` (`src/logwatch/sources/command_wrapper.py`) with chunked byte-exact passthrough, 64 KiB capped analysis line splitter, token-bucket + 50%-queue flood protection, process-tree termination via `psutil`, and bounded reader join; added `run` settings (`config.py`) and `logwatch run -- <cmd>` (`cli.py`), plus tests in `tests/test_run_wrapper.py`
- Implemented in-memory `SilenceMonitor` (`src/logwatch/pipeline/silence.py`) with O(1) per-minute ring buffer, suspend/stall grace, silence bundling (`spike > silence > new`), and wiring into `watch` and `run` (`cli.py`), plus tests in `tests/test_silence.py` (**Week 2 complete**)
- Implemented `extract_signals` / `merge_signals` (`src/logwatch/explain/signals.py`), AST-validated `KnowledgeBase` / `RuleMatch` (`src/logwatch/explain/rules.py`), 17-entry `knowledge_base/common_errors.yaml`, `Store.set_explanation` / `get_explanation` (`src/logwatch/store/db.py`), and `Explanation` / `explain_template` (`src/logwatch/explain/explainer.py`), plus tests in `tests/test_signals.py`, `tests/test_rules.py`, and `tests/test_explainer.py`
- Implemented read-only local `EvidenceRunner` (`src/logwatch/explain/evidence.py`) with local-host port checks, >60m staleness guard, informational-only `env_var_set` (no values, no `.env`/traversal reads), `disk_free`, `memory_pressure`, hardened `recent_git_change` (UTC `Z` argv), and shared time budget; wired into `config.py`, `rules.py`, `common_errors.yaml`, and `explainer.py`, plus tests in `tests/test_evidence.py`

## Next

- Week 3: wire `logwatch explain <id>` CLI command, expand KB toward top 50 errors, ignore rules

## Open issues

- `plyer` toasts cannot be pinned or clicked, so "critical = persistent" from `docs/PLAN.md` is approximated with a longer timeout (`notify_timeout_critical=30`).
- Piped output means some tools disable colors or buffer output; a TTY is not emulated.
