# Progress

## Done

- Scaffolded project (`pyproject.toml`, `src/logwatch/` layout with module docstrings, `cli.py` stub commands, `config.yaml`, `tests/test_sanity.py`, placeholder directories/files)
- Installed package in editable mode inside `.venv` (`pip install -e .[dev]`) and verified `logwatch --help` and `pytest -q`

## Next

- Week 1: configuration & models (`config.py`, `models.py`), `sources/file_tailer.py` (rotation + saved read position), `pipeline/` (multiline, normalizer, Drain3 miner), `store/db.py` (SQLite WAL), `logwatch watch`

## Open issues

- (none)
