# Logwatch: Plan (source of truth)

## What it is

Local-first agent that reads logs, groups lines into patterns (templates), detects NEW or SPIKING errors, explains likely causes as ranked hypotheses, and shows desktop pop-ups. Offline by default. No LLM in weeks 1-3.

## Architecture

Sources (FileTailer, CommandWrapper) -> Filter -> Multi-line join -> Normalize -> Template mining (Drain3) -> SQLite store -> Detector (new / spike / correlation) -> Explainer (rules + evidence checks) -> Alerter (bundle, cool-down, mute) -> Pop-up / report

## Folder structure

logwatch/
pyproject.toml
README.md
config.yaml
src/logwatch/
data/
common_errors.yaml
cli.py # typer commands
config.py
models.py # LogEvent, Template
sources/
base.py # Source interface: read() -> Iterator[LogEvent]
file_tailer.py # rotation + saved read position
command_wrapper.py # logwatch run -- <cmd>
pipeline/
parser.py
multiline.py
normalizer.py
miner.py # drain3 wrapper
detector.py # new, spike, correlation
store/
db.py
retention.py
explain/
signals.py # deterministic signal extraction
rules.py # knowledge base matching
evidence.py # local checks
explainer.py # ranked hypotheses + caching
redact.py
alerts/
desktop.py
bundler.py # bundling, cool-down, mute
tests/fixtures/
scripts/generate_noisy_logs.py
demo/sample.log

## Per-line workflow

1. Read: source yields LogEvent(timestamp, level, message, source).
2. Filter: keep WARN/ERROR/CRITICAL and stack traces. Ignore the rest unless configured.
3. Join multi-line: merge lines starting with whitespace or "Traceback" into one event.
4. Normalize: mask numbers, IDs, UUIDs, IPs, paths, timestamps.
5. Template: Drain3 returns template ID (e.g. "DB timeout after <_> ms for user <_>").
6. Store: upsert in SQLite (count+1, last_seen, keep up to 3 redacted sample lines).
7. Detect: new template? spike vs baseline? started within seconds of another template?
8. Explain (new/spike only): rules, then evidence checks.
9. Alert: pop-up immediately with what rules know.
10. Retention (hourly): drop samples older than 7 days, keep templates and hourly counts.

## Data model (SQLite, WAL mode)

- templates(id, template, first_seen, last_seen, total_count, level, status[new|known|resolved|muted], explanation_json)
- samples(id, template_id, raw_line_redacted, ts)
- hourly_counts(template_id, hour, count)
- alerts(id, template_id, type[new|spike|correlated|silence], sent_at)
- events(id, kind[commit|restart|config_change], detail, ts)
- source_state(source_path, inode_or_id, byte_offset, updated_at) # saved read position

DB path default: %APPDATA%\logwatch\logwatch.db (configurable). Writes batched ~1/second.

## CLI

logwatch watch <file> tail a file
logwatch run -- <command> launch a command and watch its output (pass output through to terminal)
logwatch report patterns and counts
logwatch explain <id> ranked hypotheses and local checks for one template
logwatch status running state and recent alerts
logwatch mute <id> / ack <id>
logwatch doctor check config, file access, DB health, own CPU/RAM
logwatch demo replay demo/sample.log

## Alerts

- Native desktop pop-up (plyer). Alert first, enrich later.
- Levels: critical (persistent), medium (normal), low (daily summary only).
- Bundle bursts (10 new errors in 5s = one pop-up). Cool-down per pattern (default 30 min unless spiking).
- Mute/ack commands. Quiet hours in config.
- Silence detection: alert if a normally chatty source logs nothing for N minutes.
- Flood protection: if lines/sec exceeds limit, cap processing, drop low-level lines first, sample.

## Explanation output (week 3)

{
"schema_version": 2,
"template_id": 17,
"severity": "medium",
"confidence": "medium",
"hypotheses": [
{"cause": "...", "likelihood": "high|medium|low", "evidence": [], "how_to_verify": "..."}
],
"what_i_could_not_see": ["..."],
"matched_rules": [
{"id": "...", "specificity": 2, "reasons": ["..."]}
],
"kb_version": "...",
"signals": ["..."]
}
Rule matching alone never returns `"high"` confidence (capped at `"medium"`). `hypotheses[].evidence` stays empty until a real evidence check supports that specific cause. Never state one cause as certain. Never invent evidence.

## Knowledge base entry format (YAML)

- id: econnrefused
  match: "ECONNREFUSED|Connection refused"
  signals: ["port", "host"]
  causes:
  - cause: "Target service is not running"
    verify: "Check the process is up and listening on the port"

## Evidence checks (local, names/booleans only)

Env var name referenced in code and whether it is set; port in use; disk/memory pressure; recent git change near first-seen time; HTTP status / exception class from the line.

## Week deliverables

Week 1: file tailer (rotation, saved read position), timestamp parsing, multi-line joiner, normalizer, Drain3 miner, SQLite store, `watch`. Done when a 10,000-line sample log collapses to a short template list with counts and survives restart and log rotation.
Week 2: new/spike detection, pop-ups with bundling/cool-down, mute/ack, silence detection, report/status, `run`, flood protection. Done when a new error triggers one pop-up and a burst becomes one bundled pop-up.
Week 3: knowledge base (top 50 errors), signal extraction, evidence checks, ranked hypotheses, ignore rules. Done when common errors get ranked causes and checks in milliseconds.

## Out of scope for now

LLM (local or cloud), embeddings, dashboard, Docker/browser sources, cloud anything.
