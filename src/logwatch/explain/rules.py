"""Rule-based knowledge base loader and matcher."""

from dataclasses import dataclass
import hashlib
from importlib import resources
from pathlib import Path
import re
import re._parser as _re_parser
from typing import TYPE_CHECKING, Annotated, Any, Literal

from pydantic import BaseModel, Field, ValidationError
import yaml

from logwatch.explain.signals import Signals

if TYPE_CHECKING:
    from logwatch.config import Settings

_MAX_REGEX_LEN = 200
_MAX_MATCH_TEXT_LEN = 2000
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
ALLOWED_EVIDENCE_CHECKS = frozenset(
    {
        "port_listening",
        "port_in_use",
        "env_var_set",
        "disk_free",
        "memory_pressure",
        "recent_git_change",
    }
)


class KnowledgeBaseError(Exception):
    """Raised when a knowledge base YAML file fails parsing or validation."""


class Cause(BaseModel):
    """A single candidate cause and read-only verification step."""

    cause: str = Field(min_length=1)
    likelihood: Literal["high", "medium", "low"]
    verify: str = Field(min_length=1)
    evidence_checks: list[str] = Field(default_factory=list)


class RuleEntry(BaseModel):
    """Single validated rule entry from a knowledge base YAML file."""

    id: str = Field(min_length=1)
    match: str | None = None
    exceptions: list[str] = Field(default_factory=list)
    http_status: list[int] = Field(default_factory=list)
    errno: list[str] = Field(default_factory=list)
    causes: list[Cause] = Field(min_length=1, max_length=5)
    examples: list[Annotated[str, Field(max_length=300)]] = Field(default_factory=list)
    near_misses: list[Annotated[str, Field(max_length=300)]] = Field(default_factory=list)


@dataclass(slots=True)
class RuleMatch:
    """Result for one knowledge base rule matching a template/samples/signals."""

    rule_id: str
    specificity: int
    reasons: list[str]
    causes: list[Cause]
    file_order: int = 0


def _has_nested_unbounded_repeat(nodes: Any, in_unbounded: bool = False) -> bool:
    """Walk a ``re._parser`` AST and return True if unbounded repeats are nested."""
    unbounded_ops = (_re_parser.MAX_REPEAT, _re_parser.MIN_REPEAT)
    for op, av in nodes:
        if op in unbounded_ops:
            _min_c, max_c, subpattern = av
            is_unbounded = max_c == _re_parser.MAXREPEAT
            if is_unbounded and in_unbounded:
                return True
            if _has_nested_unbounded_repeat(
                subpattern, in_unbounded=(in_unbounded or is_unbounded)
            ):
                return True
        elif op == _re_parser.SUBPATTERN:
            if _has_nested_unbounded_repeat(av[3], in_unbounded=in_unbounded):
                return True
        elif op == _re_parser.BRANCH:
            for branch in av[1]:
                if _has_nested_unbounded_repeat(branch, in_unbounded=in_unbounded):
                    return True
        elif op in (_re_parser.ASSERT, _re_parser.ASSERT_NOT):
            if _has_nested_unbounded_repeat(av[1], in_unbounded=in_unbounded):
                return True
        elif op == _re_parser.GROUPREF_EXISTS:
            if _has_nested_unbounded_repeat(av[1], in_unbounded=in_unbounded):
                return True
            if av[2] is not None and _has_nested_unbounded_repeat(
                av[2], in_unbounded=in_unbounded
            ):
                return True
    return False


def validate_safe_regex(pattern: str, flags: int = re.IGNORECASE) -> re.Pattern[str]:
    """Validate regex length, compilability, and absence of nested unbounded repeats."""
    if len(pattern) > _MAX_REGEX_LEN:
        raise ValueError(f"regex length {len(pattern)} exceeds {_MAX_REGEX_LEN}")

    try:
        parsed = _re_parser.parse(pattern)
    except Exception as exc:
        raise ValueError(f"invalid regex ({exc})") from exc

    try:
        nested = _has_nested_unbounded_repeat(parsed)
    except Exception as exc:
        raise ValueError(f"regex safety check failed ({exc})") from exc

    if nested:
        raise ValueError("regex contains nested unbounded repeat")

    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"invalid regex ({exc})") from exc


def _longest_mandatory_ascii_literal(nodes: Any) -> str:
    """Return the longest contiguous mandatory ASCII literal in ``nodes`` (lowercased)."""
    best = ""
    cur: list[str] = []

    def _flush() -> None:
        nonlocal best
        if len(cur) > len(best):
            best = "".join(cur)
        cur.clear()

    for op, av in nodes:
        if op == _re_parser.LITERAL and av < 128:
            cur.append(chr(av).lower())
        elif op == _re_parser.SUBPATTERN:
            inner = av[3]
            if len(inner) == 1 and inner[0][0] == _re_parser.BRANCH:
                _flush()
            else:
                # Only treat nested literal as mandatory without crossing optional boundaries.
                sub = _longest_mandatory_ascii_literal(inner)
                if len(sub) > len(best):
                    best = sub
                _flush()
        else:
            _flush()
    _flush()
    return best


def _extract_prefilter_keywords(pattern: str) -> tuple[str, ...] | None:
    """Extract sound lowercased ASCII literal prefilter keywords for each top-level branch.

    Returns ``None`` if any branch lacks a mandatory ASCII literal of length >= 3.
    Only applied when the haystack is pure ASCII (where ``re.IGNORECASE`` matches ASCII folding).
    """
    try:
        parsed = _re_parser.parse(pattern)
    except Exception:
        return None

    if len(parsed) == 1 and parsed[0][0] == _re_parser.BRANCH:
        branches = parsed[0][1][1]
    else:
        branches = [parsed]

    keywords: list[str] = []
    for branch in branches:
        lit = _longest_mandatory_ascii_literal(branch)
        if len(lit) < 3:
            return None
        keywords.append(lit)
    return tuple(dict.fromkeys(keywords))


def _validate_and_compile_regex(entry_id: str, pattern: str) -> re.Pattern[str]:
    """Validate and compile a KB rule regex, raising ``KnowledgeBaseError`` on failure."""
    try:
        return validate_safe_regex(pattern, flags=re.IGNORECASE)
    except ValueError as exc:
        raise KnowledgeBaseError(f"Rule '{entry_id}': {exc}") from exc


def _exception_matches(signal_exc: str, candidates: list[str]) -> bool:
    """Return True if ``signal_exc`` matches any candidate exception name."""
    sig_lower = signal_exc.lower()
    sig_short = sig_lower.rsplit(".", 1)[-1]
    for cand in candidates:
        c_lower = cand.lower()
        if sig_lower == c_lower or sig_short == c_lower:
            return True
    return False


def _parse_kb_bytes(
    raw_bytes: bytes, source_label: str, seen_ids: set[str]
) -> tuple[list[RuleEntry], dict[str, re.Pattern[str]]]:
    """Parse and validate YAML KB bytes with ``yaml.safe_load`` against ``seen_ids``."""
    try:
        raw_text = raw_bytes.decode("utf-8")
        parsed = yaml.safe_load(raw_text)
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        raise KnowledgeBaseError(f"Invalid YAML in {source_label}: {reason}") from exc

    if not isinstance(parsed, list):
        raise KnowledgeBaseError(f"Knowledge base {source_label} must be a YAML list")

    entries: list[RuleEntry] = []
    compiled: dict[str, re.Pattern[str]] = {}

    for idx, raw_entry in enumerate(parsed):
        if not isinstance(raw_entry, dict):
            raise KnowledgeBaseError(f"Rule at index {idx} must be a mapping")
        entry_id = str(raw_entry.get("id", f"<index {idx}>"))
        if not _SLUG_RE.match(entry_id):
            raise KnowledgeBaseError(f"Rule '{entry_id}': invalid slug id")
        if entry_id in seen_ids:
            raise KnowledgeBaseError(f"Rule '{entry_id}': duplicate id")
        seen_ids.add(entry_id)

        try:
            entry = RuleEntry.model_validate(raw_entry)
        except ValidationError as exc:
            first = exc.errors()[0]
            loc = ".".join(str(p) for p in first.get("loc", ())) or "entry"
            msg = first.get("msg", "invalid value")
            raise KnowledgeBaseError(f"Rule '{entry_id}': {loc}: {msg}") from exc

        if not (entry.match or entry.exceptions or entry.http_status or entry.errno):
            raise KnowledgeBaseError(
                f"Rule '{entry_id}': at least one of match, exceptions, http_status, or errno is required"
            )

        for cause in entry.causes:
            for check_id in cause.evidence_checks:
                if check_id not in ALLOWED_EVIDENCE_CHECKS:
                    raise KnowledgeBaseError(
                        f"Rule '{entry_id}': unknown evidence check '{check_id}'"
                    )

        if entry.match is not None:
            compiled[entry.id] = _validate_and_compile_regex(entry.id, entry.match)

        entries.append(entry)

    return entries, compiled


class KnowledgeBase:
    """Validated collection of precompiled error-matching rules."""

    def __init__(
        self,
        entries: list[RuleEntry],
        compiled_regexes: dict[str, re.Pattern[str]],
        version: str,
    ) -> None:
        """Initialize a knowledge base from validated entries."""
        self.entries = entries
        self._compiled = compiled_regexes
        self._prefilters: dict[str, tuple[str, ...]] = {}
        for entry in entries:
            if entry.match is not None and entry.id in compiled_regexes:
                kws = _extract_prefilter_keywords(entry.match)
                if kws is not None:
                    self._prefilters[entry.id] = kws
        self.version = version

    @classmethod
    def load(cls, path: str | Path) -> "KnowledgeBase":
        """Load, validate, and precompile rules from a YAML file."""
        kb_path = Path(path)
        try:
            raw_bytes = kb_path.read_bytes()
        except OSError as exc:
            reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            raise KnowledgeBaseError(f"Cannot read knowledge base {kb_path}: {reason}") from exc

        version = hashlib.sha256(raw_bytes).hexdigest()
        entries, compiled = _parse_kb_bytes(raw_bytes, str(kb_path), set())
        return cls(entries=entries, compiled_regexes=compiled, version=version)

    def match(
        self, template: str, samples: list[str], signals: Signals
    ) -> list[RuleMatch]:
        """Match template, redacted samples, and signals against all rules."""
        haystack = "\n".join([template, *samples])[:_MAX_MATCH_TEXT_LEN]
        is_ascii = haystack.isascii()
        haystack_lower = haystack.lower() if is_ascii else ""
        matches: list[RuleMatch] = []

        for order, entry in enumerate(self.entries):
            reasons: list[str] = []

            regex = self._compiled.get(entry.id)
            if regex is not None:
                kws = self._prefilters.get(entry.id) if is_ascii else None
                if kws is None or any(kw in haystack_lower for kw in kws):
                    m = regex.search(haystack)
                    if m is not None:
                        reasons.append(f"matched text '{m.group(0)}'")

            if (
                entry.exceptions
                and signals.exception_class is not None
                and _exception_matches(signals.exception_class, entry.exceptions)
            ):
                reasons.append(f"exception {signals.exception_class}")

            if (
                entry.http_status
                and signals.http_status is not None
                and signals.http_status in entry.http_status
            ):
                reasons.append(f"HTTP status {signals.http_status}")

            if (
                entry.errno
                and signals.errno_name is not None
                and signals.errno_name in entry.errno
            ):
                reasons.append(f"errno {signals.errno_name}")

            if reasons:
                matches.append(
                    RuleMatch(
                        rule_id=entry.id,
                        specificity=len(reasons),
                        reasons=reasons,
                        causes=list(entry.causes),
                        file_order=order,
                    )
                )

        matches.sort(key=lambda r: (-r.specificity, r.file_order))
        return matches


def load_default_kb(settings: "Settings") -> KnowledgeBase:
    """Load the packaged knowledge base and optionally append ``settings.extra_kb_path``."""
    try:
        bundled_bytes = (
            resources.files("logwatch.data")
            .joinpath("common_errors.yaml")
            .read_bytes()
        )
    except OSError as exc:
        reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        raise KnowledgeBaseError(
            f"Cannot read bundled knowledge base: {reason}"
        ) from exc

    seen_ids: set[str] = set()
    entries, compiled = _parse_kb_bytes(
        bundled_bytes, "logwatch.data/common_errors.yaml", seen_ids
    )
    hasher = hashlib.sha256(bundled_bytes)

    extra_path_str = settings.extra_kb_path
    if extra_path_str:
        extra_path = Path(extra_path_str)
        try:
            extra_bytes = extra_path.read_bytes()
        except OSError as exc:
            reason = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
            raise KnowledgeBaseError(
                f"Cannot read extra knowledge base {extra_path}: {reason}"
            ) from exc

        extra_entries, extra_compiled = _parse_kb_bytes(
            extra_bytes, str(extra_path), seen_ids
        )
        entries.extend(extra_entries)
        compiled.update(extra_compiled)
        hasher.update(b"\0")
        hasher.update(extra_bytes)

    return KnowledgeBase(
        entries=entries, compiled_regexes=compiled, version=hasher.hexdigest()
    )
