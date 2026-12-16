# Log Watcher — AI-Powered Local Log Monitoring Agent

**Log Watcher** is a lightweight, local-first developer tool that continuously monitors application logs, detects new or unusual error patterns, and explains potential root causes with evidence-based debugging suggestions.

Instead of forcing developers to search through thousands of repetitive log lines, Log Watcher groups similar errors into patterns, tracks their frequency, identifies sudden error spikes, and highlights issues that need attention. It combines rule-based analysis with optional local LLM integration to provide ranked explanations, confidence levels, and practical verification steps.

## Key Features

- **Real-Time Log Monitoring:** Watches application log files and captures standard output and standard error from launched commands.
- **Intelligent Error Grouping:** Uses Drain3-based log template mining to group repetitive errors into meaningful patterns.
- **New Error Detection:** Identifies previously unseen error patterns and highlights them for investigation.
- **Error Spike Detection:** Detects unusual increases in the frequency of known errors.
- **AI-Assisted Root-Cause Analysis:** Generates ranked potential causes, supporting evidence, confidence levels, and debugging checks.
- **Privacy-First Architecture:** Processes logs locally by default, with sensitive-data redaction and optional cloud AI integration disabled unless explicitly enabled.
- **Desktop Notifications:** Alerts developers about new or escalating errors while reducing repetitive notifications through deduplication and cooldowns.
- **Persistent Local Storage:** Uses SQLite to maintain error patterns, historical counts, explanations, and feedback.
- **Developer-Friendly CLI:** Provides commands for monitoring, reporting, explaining errors, managing alerts, and checking system health.

## Technology Stack

- **Language:** Python
- **Log Processing:** Drain3, custom parsing and normalization
- **Database:** SQLite
- **AI Integration:** Rule-based explanation engine with optional local LLM support
- **CLI:** Typer and Rich
- **Notifications:** Plyer or a compatible desktop notification library
- **Configuration:** YAML and Pydantic
- **Testing:** Pytest

## How It Works

1. Monitor application logs or the output of a launched command.
2. Filter irrelevant entries and combine multiline stack traces.
3. Normalize dynamic values and group similar log messages into templates.
4. Store pattern metadata and track historical error frequency.
5. Detect new patterns, sudden spikes, and potentially correlated errors.
6. Analyze errors using rules and local evidence checks, with optional AI assistance.
7. Notify the developer and save the explanation for future reference.

## Design Principles

- Local-first processing and privacy by default.
- Lightweight monitoring with minimal unnecessary computation.
- Explainable, evidence-based debugging suggestions rather than overconfident root-cause claims.
- Human-controlled remediation: the tool recommends checks and fixes but does not execute them automatically.
- Extensible architecture for adding future log sources and integrations.

## Project Roadmap

**V1 — Core Monitoring:** Log ingestion, error grouping, new-pattern and spike detection, SQLite storage, CLI commands, desktop alerts, rule-based explanations, and optional local AI.

**Future Enhancements:** Error correlation, Git change awareness, similar-error retrieval, a local web dashboard, Docker and browser log support, additional notification channels, and QA_Tester integration.

> Log Watcher is designed first as a local developer tool. Production-server and multi-user capabilities are planned future enhancements, not claims about the current implementation.
