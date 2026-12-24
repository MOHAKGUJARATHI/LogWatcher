# Logwatch

Local-first log monitoring agent: tails logs, groups lines into templates, detects new/spiking errors, explains likely causes, shows desktop pop-ups. Owner: Mohak.

## Read first

1. docs/PLAN.md (design, source of truth)
2. docs/PROGRESS.md (current status)

## Current scope: weeks 1-3 only

- Week 1: file tailer (rotation, saved read position), timestamp parsing, multi-line joiner, normalizer, Drain3 miner, SQLite store (WAL), `logwatch watch`
- Week 2: new/spike detection, pop-ups with bundling/cool-down, mute/ack, silence detection, `report`, `status`, `run -- <cmd>`, flood protection
- Week 3: rule-based knowledge base (top 50 errors), signal extraction, local evidence checks, ranked hypotheses
- DO NOT build LLM, embeddings, dashboard, Docker/browser sources.

## Stack

Python 3.11+, src layout, drain3, watchdog, typer, rich, pydantic, pyyaml, psutil, plyer, sqlite3 (stdlib), pytest.

## Rules

1. Plan first: write a short plan, wait for approval before editing.
2. One small task at a time. Max ~5 files per change.
3. Every module gets pytest tests with fixtures in tests/fixtures/.
4. Type hints and short docstrings on all public functions.
5. No LLM or network calls. Everything runs offline.
6. Explanations are ranked hypotheses with a check each. Never one certain cause.
7. Redact secrets (keys, tokens, emails, IPs) before storing any raw line.
8. Evidence checks return env var NAMES and booleans, never values.
9. The tool suggests only. It never runs fixes, deletes, or restarts anything.
10. Keep per-line processing cheap: normalize, hash, counter update. No heavy work per line.
11. New log sources go behind the Source interface in sources/base.py.
12. Windows. Use the project .venv only: .venv\Scripts\python -m pip ... and .venv\Scripts\python -m pytest.
13. Tests never depend on the current date or time. Use fixed timestamps or an injected clock.
## Git
14. Work only on the current feature branch. Never commit to main.
15. Small commits using Conventional Commits (feat:, fix:, test:, docs:, chore:).
16. DO NOT push, merge, rebase, force-push, or change remotes. Mohak does that.
17. Before committing, run `git status`. Never commit .env, *.db, or real logs.

## DO NOT

- Read, print, or edit .env files or any secrets.
- Install packages not listed in Stack without asking.
- Run destructive commands (rm -rf, drop table, git push --force).
- Refactor files outside the current task.
- Claim a task is done without running the verification.

## Done means

1. `pytest` passes.
2. Verification from the task prompt was run and its raw output pasted.
3. docs/PROGRESS.md updated (done, next, open issues).
4. Summary: what changed, non-obvious decisions.

## Verification style

Use raw queries/commands, not assumptions. Example:
`sqlite3 <db> "SELECT template, total_count FROM templates ORDER BY total_count DESC LIMIT 10;"`
