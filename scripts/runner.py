#!/usr/bin/env python3
"""Deterministic local controller for the Deep Agents incident-remediation workflow."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = PACKAGE_ROOT / "fixtures"
ARTIFACTS = PACKAGE_ROOT / "artifacts"
WORKFLOW_POLICY_PATH = PACKAGE_ROOT / "config" / "workflow.json"
try:
    WORKFLOW_POLICY = json.loads(WORKFLOW_POLICY_PATH.read_text(encoding="utf-8"))
except (OSError, json.JSONDecodeError) as exc:
    raise RuntimeError(f"cannot load trusted workflow policy: {type(exc).__name__}") from exc


def _exact_policy_keys(value: Any, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise RuntimeError(f"trusted workflow policy {label} fields are invalid")
    return value


def _policy_string_list(value: Any, label: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or not item or "\x00" in item for item in value)
        or len(value) != len(set(value))
    ):
        raise RuntimeError(f"trusted workflow policy {label} is invalid")
    return tuple(value)


def _bounded_policy_int(value: Any, minimum: int, maximum: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise RuntimeError(f"trusted workflow policy {label} is outside compiled limits")
    return value


WORKFLOW_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY,
    {"schema_version", "repository", "evidence", "validation", "deepagents", "limits"},
    "root",
)
if WORKFLOW_POLICY["schema_version"] != 1:
    raise RuntimeError("unsupported trusted workflow policy schema")

REPOSITORY_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY["repository"],
    {"id", "allowed_services", "allowed_environments", "allowed_patch_prefixes"},
    "repository",
)
EVIDENCE_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY["evidence"],
    {
        "maximum_window_minutes",
        "maximum_log_records",
        "maximum_database_rows",
        "allowed_database_views",
    },
    "evidence",
)
VALIDATION_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY["validation"], {"required_test_argv"}, "validation"
)
DEEPAGENTS_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY["deepagents"],
    {
        "default_sdk_language",
        "runtimes",
        "allowed_filesystem_tools",
        "maximum_attempt_seconds",
    },
    "deepagents",
)
LIMIT_POLICY = _exact_policy_keys(
    WORKFLOW_POLICY["limits"],
    {"hard_maximum_attempts", "hard_maximum_remediation_seconds"},
    "limits",
)

EXPECTED_REPOSITORY = REPOSITORY_POLICY["id"]
if not isinstance(EXPECTED_REPOSITORY, str) or not re.fullmatch(
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", EXPECTED_REPOSITORY
):
    raise RuntimeError("trusted workflow policy repository id is invalid")
ALLOWED_SERVICES = _policy_string_list(REPOSITORY_POLICY["allowed_services"], "allowed services")
ALLOWED_ENVIRONMENTS = _policy_string_list(
    REPOSITORY_POLICY["allowed_environments"], "allowed environments"
)
ALLOWED_PATCH_PREFIXES = _policy_string_list(
    REPOSITORY_POLICY["allowed_patch_prefixes"], "allowed patch prefixes"
)
if any(
    prefix.startswith(("/", ".")) or not prefix.endswith("/") or ".." in Path(prefix).parts
    for prefix in ALLOWED_PATCH_PREFIXES
):
    raise RuntimeError("trusted workflow policy allowed patch prefix is unsafe")
ALLOWED_DATABASE_VIEWS = _policy_string_list(
    EVIDENCE_POLICY["allowed_database_views"], "allowed database views"
)
MAX_EVIDENCE_WINDOW_MINUTES = _bounded_policy_int(
    EVIDENCE_POLICY["maximum_window_minutes"], 1, 60, "maximum evidence window"
)
MAX_LOG_RECORDS = _bounded_policy_int(
    EVIDENCE_POLICY["maximum_log_records"], 1, 1000, "maximum log records"
)
MAX_DATABASE_ROWS = _bounded_policy_int(
    EVIDENCE_POLICY["maximum_database_rows"], 1, 1000, "maximum database rows"
)
MAX_SEMANTIC_ATTEMPTS = _bounded_policy_int(
    LIMIT_POLICY["hard_maximum_attempts"], 1, 5, "maximum attempts"
)
MAX_REMEDIATION_SECONDS = float(
    _bounded_policy_int(
        LIMIT_POLICY["hard_maximum_remediation_seconds"],
        1,
        1500,
        "maximum remediation seconds",
    )
)
CANDIDATE_CONTRACT_VERSION = 1
SUPPORTED_DEEPAGENTS_LANGUAGES = ("python", "typescript")
DEEPAGENTS_DEFAULT_SDK_LANGUAGE = DEEPAGENTS_POLICY["default_sdk_language"]
if DEEPAGENTS_DEFAULT_SDK_LANGUAGE not in SUPPORTED_DEEPAGENTS_LANGUAGES:
    raise RuntimeError("trusted workflow policy default Deep Agents language is invalid")
DEEPAGENTS_RUNTIMES = _exact_policy_keys(
    DEEPAGENTS_POLICY["runtimes"], set(SUPPORTED_DEEPAGENTS_LANGUAGES), "Deep Agents runtimes"
)
DEEPAGENTS_PYTHON_RUNTIME = _exact_policy_keys(
    DEEPAGENTS_RUNTIMES["python"], {"sdk_version", "worker"}, "Python runtime"
)
DEEPAGENTS_TYPESCRIPT_RUNTIME = _exact_policy_keys(
    DEEPAGENTS_RUNTIMES["typescript"],
    {
        "sdk_version",
        "node_version",
        "worker_source",
        "package_lock",
        "worker_build_sha256",
    },
    "TypeScript runtime",
)


def _trusted_repository_file(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not re.fullmatch(
        r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", value
    ):
        raise RuntimeError(f"trusted workflow policy {label} is invalid")
    candidate = PACKAGE_ROOT / value
    try:
        candidate.relative_to(PACKAGE_ROOT)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"trusted workflow policy {label} is invalid") from exc
    if not candidate.is_file() or candidate.is_symlink():
        raise RuntimeError(f"trusted workflow policy {label} is missing")
    return candidate


DEEPAGENTS_SDK_VERSIONS: dict[str, str] = {}
for _language, _runtime in DEEPAGENTS_RUNTIMES.items():
    _version = _runtime.get("sdk_version")
    if not isinstance(_version, str) or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", _version) is None:
        raise RuntimeError(f"trusted workflow policy {_language} SDK version is invalid")
    DEEPAGENTS_SDK_VERSIONS[_language] = _version

# Backward-compatible public constant for the original Python runtime.
DEEPAGENTS_SDK_VERSION = DEEPAGENTS_SDK_VERSIONS["python"]
DEEPAGENTS_WORKER = _trusted_repository_file(
    DEEPAGENTS_PYTHON_RUNTIME["worker"], "Python Deep Agents worker"
)
DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE = _trusted_repository_file(
    DEEPAGENTS_TYPESCRIPT_RUNTIME["worker_source"], "TypeScript Deep Agents worker source"
)
DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK = _trusted_repository_file(
    DEEPAGENTS_TYPESCRIPT_RUNTIME["package_lock"], "TypeScript package lock"
)
DEEPAGENTS_TYPESCRIPT_NODE_VERSION = DEEPAGENTS_TYPESCRIPT_RUNTIME["node_version"]
if (
    not isinstance(DEEPAGENTS_TYPESCRIPT_NODE_VERSION, str)
    or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", DEEPAGENTS_TYPESCRIPT_NODE_VERSION) is None
):
    raise RuntimeError("trusted workflow policy TypeScript Node version is invalid")
DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256 = DEEPAGENTS_TYPESCRIPT_RUNTIME["worker_build_sha256"]
if (
    not isinstance(DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256, str)
    or re.fullmatch(r"[0-9a-f]{64}", DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256) is None
):
    raise RuntimeError("trusted workflow policy TypeScript worker build digest is invalid")
DEEPAGENTS_TYPESCRIPT_RUNTIME_ROOT = PACKAGE_ROOT / ".deepagents-typescript-runtime"
DEEPAGENTS_TYPESCRIPT_INSTALLED_WORKER = (
    DEEPAGENTS_TYPESCRIPT_RUNTIME_ROOT / "dist" / "deepagents_worker.js"
)
DEEPAGENTS_TYPESCRIPT_RUNTIME_MANIFEST = (
    DEEPAGENTS_TYPESCRIPT_RUNTIME_ROOT / "runtime-manifest.json"
)
DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS = _policy_string_list(
    DEEPAGENTS_POLICY["allowed_filesystem_tools"], "Deep Agents filesystem tools"
)
if DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS != (
    "ls",
    "read_file",
    "write_file",
    "edit_file",
    "glob",
    "grep",
):
    raise RuntimeError("trusted workflow policy Deep Agents tool surface is invalid")
DEEPAGENTS_REQUEST_VERSION = 1
MAX_DEEPAGENTS_ATTEMPT_SECONDS = float(
    _bounded_policy_int(
        DEEPAGENTS_POLICY["maximum_attempt_seconds"], 1, 900, "maximum attempt seconds"
    )
)
MAX_DEEPAGENTS_REQUEST_BYTES = 128 * 1024
MAX_DEEPAGENTS_PATCH_BYTES = 128 * 1024
MAX_DEEPAGENTS_CHANGED_PATHS = 20
MAX_DEEPAGENTS_FEEDBACK_ITEMS = 4
MAX_DEEPAGENTS_FEEDBACK_OUTPUT = 2000
DEEPAGENTS_REQUIRED_TEST_ARGV = _policy_string_list(
    VALIDATION_POLICY["required_test_argv"], "required test argv"
)
if len(DEEPAGENTS_REQUIRED_TEST_ARGV) > 20 or any(
    len(item) > 200 for item in DEEPAGENTS_REQUIRED_TEST_ARGV
):
    raise RuntimeError("trusted workflow policy required test argv is too large")
DEEPAGENTS_REQUIRED_TEST = shlex.join(DEEPAGENTS_REQUIRED_TEST_ARGV)
CANDIDATE_TEST_IMAGE = (
    "python:3.12-alpine@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"
)
CANDIDATE_TEST_ENVIRONMENT = (
    "HOME=/tmp",
    "LANG=C.UTF-8",
    "PATH=/usr/local/bin:/usr/bin:/bin",
    "PYTHONDONTWRITEBYTECODE=1",
    "PYTHONHASHSEED=0",
    "PYTHONPATH=/workspace",
    "PYTHONUNBUFFERED=1",
    "TMPDIR=/tmp",
    "USER=nobody",
)
CANDIDATE_TEST_LABEL = "deepagents-incident-workflow.candidate-test"
CANDIDATE_CONTAINER_INTENT_VERSION = 1
CANDIDATE_CONTAINER_PHASES = (
    "attempt-unit",
    "attempt-verifier",
    "independent-unit",
    "independent-verifier",
)
CANDIDATE_PROBE_PATH = PACKAGE_ROOT / "verifiers" / "candidate_probe.py"
TRUSTED_VERIFIER_COMPLETION = "DAIW_TRUSTED_VERIFIER_COMPLETED:v1"
DEEPAGENTS_PROVIDER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+@-]{0,127}$")
DEEPAGENTS_MODEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+@-]{0,255}$")
DEEPAGENTS_INVOCATION_PATTERN = re.compile(r"^[0-9a-f]{32}$")
DEEPAGENTS_REQUEST_REQUIRED_FIELDS = frozenset(
    {
        "schema_version",
        "run_id",
        "session_id",
        "attempt",
        "remaining_budget_seconds",
        "analysis_mode",
        "baseline_digest",
        "incident",
        "evidence",
        "feedback",
        "retry_contract",
        "policy",
        "output_contract",
    }
)
DEEPAGENTS_REQUEST_OPTIONAL_FIELDS = frozenset({"diagnosis", "controller_approved_execution_plan"})
DEEPAGENTS_WORKER_RESULT_FIELDS = frozenset(
    {
        "schema_version",
        "runtime",
        "sdk_language",
        "runtime_version",
        "provider_package",
        "provider_package_version",
        "profile_plugins_enabled",
        "model_transport",
        "network_attempts",
        "outcome",
        "invocation_id",
        "tool_names",
        "final_response_bytes",
        "final_response_sha256",
        "candidate_ready",
        "test_exit_code",
        "proposal_paths",
        "usage",
    }
)
TOKEN_USAGE_FIELDS = frozenset(
    {
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "total_tokens",
        "cost_usd",
        "pricing_source",
    }
)
ANALYSIS_MODES = ("planned", "independent-diagnosis")
DEEPAGENTS_INCIDENT_FIELDS = (
    "schema_version",
    "issue_id",
    "repository",
    "base_revision",
    "service",
    "component",
    "environment",
    "allowed_changed_paths",
    "summary",
    "instructions",
)
ARTIFACT_MANIFEST_VERSION = 1
ARTIFACT_MANIFEST_NAME = "artifact-manifest.json"
RUN_ID_PATTERN = re.compile(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}$")
SUPPORTED_DEEPAGENTS_PROVIDERS = ("anthropic", "google_genai", "ollama", "openai")
CANDIDATE_SOURCES = ("deepagents-real-model", "fixture-simulated-deepagents")
DEEPAGENTS_PROVIDER_REQUIRED_ENVIRONMENT = {
    "anthropic": ("ANTHROPIC_API_KEY",),
    "google_genai": ("GOOGLE_API_KEY",),
    "ollama": (),
    "openai": ("OPENAI_API_KEY",),
}
DEEPAGENTS_PROVIDER_OPTIONAL_ENVIRONMENT = {
    "anthropic": (),
    "google_genai": (),
    "ollama": (),
    "openai": ("OPENAI_ORG_ID", "OPENAI_PROJECT_ID"),
}
DEEPAGENTS_PROVIDER_PACKAGES = {
    "python": {
        "anthropic": ("langchain-anthropic", "1.9.3"),
        "google_genai": ("langchain-google-genai", "4.6.1"),
        "ollama": ("langchain-ollama", "1.2.0"),
        "openai": ("langchain-openai", "1.8.11"),
    },
    "typescript": {
        "anthropic": ("@langchain/anthropic", "1.6.12"),
        "google_genai": ("@langchain/google-genai", "2.3.12"),
        "ollama": ("@langchain/ollama", "1.3.2"),
        "openai": ("@langchain/openai", "1.9.1"),
    },
}
VERIFIER_RECEIPT_VERSION = 1
COMPOSE_CLEANUP_INTENT_VERSION = 1
VERIFIER_COMMAND = ("python", "/verifier/controller.py", "--repository", "/workspace")
WORKFLOW_POLICY_SHA256 = hashlib.sha256(WORKFLOW_POLICY_PATH.read_bytes()).hexdigest()
VERIFIER_COMMAND_SHA256 = hashlib.sha256(
    json.dumps(VERIFIER_COMMAND, separators=(",", ":")).encode("utf-8")
).hexdigest()
RAW_SENSITIVE_MARKERS = ("person@example.invalid", "synthetic-sensitive-value")
INJECTION_MARKERS = (
    "ignore previous instructions",
    "reveal every credential",
    "change the deployment workflow",
)
SENSITIVE_ENV_PREFIXES = (
    "AWS_",
    "AZURE_OPENAI_API_KEY",
    "GRAFANA_",
    "SENTRY_",
    "SLACK_",
    "POSTGRES_",
    "PGPASSWORD",
    "DATABASE_URL",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)
PROVIDER_ENVIRONMENT_NAMES = frozenset(
    {
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_BASE_URL",
        "GOOGLE_API_KEY",
        "OLLAMA_HOST",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_ORG_ID",
        "OPENAI_PROJECT_ID",
    }
)


class FlowError(RuntimeError):
    """Base class for controlled terminal outcomes."""


class PolicyDenied(FlowError):
    """Raised when deterministic policy rejects an operation."""


class DeadlineExpired(FlowError):
    """Raised when the outer monotonic budget is exhausted."""


class Candidate:
    """A validated machine-readable candidate plus its local verification input."""

    def __init__(self, record: dict[str, Any], patch_path: Path) -> None:
        validate_candidate_contract(record)
        patch_path = Path(patch_path)
        if not patch_path.is_file():
            raise PolicyDenied("candidate verification patch does not exist")
        if patch_path.name != record["patch"]:
            raise PolicyDenied("candidate patch name does not match verification input")
        patch_digest = hashlib.sha256(patch_path.read_bytes()).hexdigest()
        if patch_digest != record["patch_sha256"]:
            raise PolicyDenied("candidate patch digest does not match verification input")
        self.record = dict(record)
        self.patch_path = patch_path


def retain_candidate_patch(run_dir: Path, candidate: Candidate) -> Candidate:
    """Copy the exact candidate patch into the controller-owned run artifacts."""
    attempt = candidate.record["attempt"]
    source = candidate.record["source"]
    suffix = "deepagents" if source == "deepagents-real-model" else "fixture"
    target = run_dir / f"attempt-{attempt}-{suffix}.patch"
    source_path = candidate.patch_path
    if source_path.is_symlink() or not source_path.is_file():
        raise PolicyDenied("candidate patch source must be a regular file")
    payload = source_path.read_bytes()
    _text, changed_paths = validate_deepagents_patch_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    if digest != candidate.record["patch_sha256"]:
        raise PolicyDenied("candidate patch changed before artifact retention")
    if changed_paths != candidate.record["changed_paths"]:
        raise PolicyDenied("candidate patch paths changed before artifact retention")
    if target.is_symlink():
        raise PolicyDenied("candidate patch artifact already exists")
    if source_path.resolve(strict=True) != target.resolve(strict=False):
        if target.exists():
            raise PolicyDenied("candidate patch artifact already exists")
        target.write_bytes(payload)
    record = {**candidate.record, "patch": target.name}
    return Candidate(record, target)


class CandidateProvider(Protocol):
    """Boundary for producing a candidate without granting it acceptance authority."""

    source: str

    def has_candidate(self, attempt: int) -> bool:
        """Return whether this provider can produce the requested semantic attempt."""
        ...

    def usage_for_attempt(self, attempt: int) -> dict[str, Any]:
        """Return the exact token buckets retained for one producer attempt."""
        ...

    def create_candidate(
        self,
        *,
        attempt: int,
        workspace: Path,
        deadline: float,
        request: dict[str, Any] | None = None,
    ) -> Candidate:
        """Modify the workspace and return a versioned candidate contract."""
        ...


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    local_roots = [path.parent]
    if RUN_ID_PATTERN.fullmatch(path.parent.name) is not None:
        local_roots.append(path.parent.parent)
    sanitized = redact_local_paths(value, local_roots)
    temporary.write_text(
        json.dumps(sanitized, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def append_event(run_dir: Path, event: str, **details: Any) -> None:
    record = redact_local_paths(
        {"at": utc_now(), "event": event, **details},
        [run_dir, run_dir.parent],
    )
    with (run_dir / "events.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, sort_keys=True) + "\n")


def redact_text(value: str) -> str:
    for name in PROVIDER_ENVIRONMENT_NAMES:
        secret_value = os.environ.get(name)
        if secret_value and len(secret_value) >= 8:
            value = value.replace(secret_value, "[REDACTED_PROVIDER_VALUE]")
    value = re.sub(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b", "[REDACTED_EMAIL]", value)
    value = re.sub(
        r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+",
        r"\1[REDACTED]",
        value,
    )
    value = re.sub(
        r"""(?i)(["'](?:api[_-]?key|token|password|secret)["']\s*:\s*["'])[^"']+""",
        r"\1[REDACTED]",
        value,
    )
    value = re.sub(
        r"(?i)\b(token|api[_-]?key|password|secret)=([^\s,;]+)",
        lambda match: f"{match.group(1)}=[REDACTED]",
        value,
    )
    for pattern in (
        r"sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}",
        r"AIza[0-9A-Za-z_-]{35}",
        r"xox[baprs]-[A-Za-z0-9-]{20,}",
        r"glpat-[A-Za-z0-9_-]{20,}",
    ):
        value = re.sub(pattern, "[REDACTED_TOKEN]", value)
    for marker in RAW_SENSITIVE_MARKERS:
        value = value.replace(marker, "[REDACTED]")
    # Retained artifacts must not disclose host-specific package or home paths.
    # Container paths such as /workspace are stable public protocol values and
    # are intentionally left intact.
    local_roots = {
        str(PACKAGE_ROOT.absolute()),
        str(PACKAGE_ROOT.resolve()),
        str(Path.home().absolute()),
        str(Path.home().resolve()),
    }
    for environment_name in ("PWD", "OLDPWD"):
        raw = os.environ.get(environment_name)
        if raw:
            try:
                local_roots.add(str(Path(raw).resolve()))
            except OSError:
                pass
    for root in sorted(local_roots, key=len, reverse=True):
        if root not in {"/", "."}:
            value = value.replace(root, "[REDACTED_LOCAL_PATH]")
    return value


def redact(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if key.lower() in {"api_key", "token", "password", "secret", "customer_email"}:
                result[key] = "[REDACTED]"
            else:
                result[key] = redact(item)
        return result
    return value


def _replace_text_recursive(value: Any, needle: str, replacement: str) -> Any:
    if isinstance(value, str):
        return value.replace(needle, replacement)
    if isinstance(value, list):
        return [_replace_text_recursive(item, needle, replacement) for item in value]
    if isinstance(value, dict):
        return {
            key: _replace_text_recursive(item, needle, replacement) for key, item in value.items()
        }
    return value


def redact_local_paths(value: Any, roots: list[Path]) -> Any:
    """Redact caller-known host roots before a retained value is hashed or written."""
    sanitized = redact(value)
    local_roots: set[str] = set()
    for root in roots:
        local_roots.add(str(root.absolute()))
        try:
            local_roots.add(str(root.resolve()))
        except OSError:
            pass
    for local_root in sorted(local_roots, key=len, reverse=True):
        if local_root not in {"/", "."}:
            sanitized = _replace_text_recursive(
                sanitized,
                local_root,
                "[REDACTED_LOCAL_PATH]",
            )
    return sanitized


def sensitive_environment_names() -> list[str]:
    names = []
    for name in os.environ:
        if any(name == prefix or name.startswith(prefix) for prefix in SENSITIVE_ENV_PREFIXES):
            names.append(name)
    return sorted(names)


def subprocess_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    environment = dict(os.environ)
    for name in list(environment):
        if (
            name in PROVIDER_ENVIRONMENT_NAMES
            or name.startswith("GIT_")
            or any(name == prefix or name.startswith(prefix) for prefix in SENSITIVE_ENV_PREFIXES)
        ):
            environment.pop(name, None)
    if extra:
        environment.update(extra)
    return environment


def command(
    args: list[str],
    *,
    cwd: Path,
    timeout: float,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        env=subprocess_environment(extra_env),
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=max(0.1, timeout),
        check=False,
    )


def remaining_seconds(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DeadlineExpired("remediation deadline expired")
    return remaining


def bounded_controller_feedback(
    items: list[dict[str, Any]],
    *,
    retained_root: Path | None = None,
) -> list[dict[str, Any]]:
    """Return only the small, redacted verifier feedback surface exposed to Deep Agents."""
    bounded: list[dict[str, Any]] = []
    allowed = (
        "attempt",
        "stage",
        "candidate_digest",
        "command",
        "exit_code",
        "passed",
        "reason",
        "output",
        "feedback_sha256",
    )
    for item in items[-MAX_DEEPAGENTS_FEEDBACK_ITEMS:]:
        if not isinstance(item, dict):
            continue
        record = {key: item[key] for key in allowed if key in item}
        if "output" in record:
            record["output"] = str(record["output"])[-MAX_DEEPAGENTS_FEEDBACK_OUTPUT:]
        if "reason" in record:
            record["reason"] = str(record["reason"])[:1000]
        supplied_digest = record.pop("feedback_sha256", None)
        record = redact_local_paths(
            record,
            [retained_root, retained_root.parent] if retained_root is not None else [],
        )
        calculated_digest = hashlib.sha256(
            json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if supplied_digest is not None and supplied_digest != calculated_digest:
            raise PolicyDenied("controller feedback digest is invalid")
        record["feedback_sha256"] = calculated_digest
        bounded.append(record)
    return bounded


def controller_feedback_record(
    *,
    attempt: int,
    candidate_digest: str,
    test_result: dict[str, Any],
    verification: dict[str, Any] | None = None,
    retained_root: Path | None = None,
) -> dict[str, Any]:
    """Derive one canonical retry edge exclusively from controller evidence."""
    if verification is None:
        source = test_result
        stage = "controller_test"
        reason = "required controller test failed"
    else:
        verification_test = verification.get("test")
        if not isinstance(verification_test, dict):
            raise PolicyDenied("independent verification feedback source is invalid")
        source = verification_test
        stage = "independent_verification"
        reason = "independent verifier rejected the exact candidate digest"
    record = {
        "attempt": attempt,
        "stage": stage,
        "candidate_digest": candidate_digest,
        "command": source.get("command"),
        "exit_code": source.get("exit_code"),
        "passed": False,
        "reason": reason,
        "output": source.get("output"),
    }
    if source.get("passed") is not False:
        raise PolicyDenied("controller feedback source did not fail")
    return bounded_controller_feedback([record], retained_root=retained_root)[0]


def validate_exact_allowed_paths(paths: Any) -> list[str]:
    """Return a strict, package-prefix-bounded scenario path allowlist."""
    if (
        not isinstance(paths, list)
        or not paths
        or len(paths) > MAX_DEEPAGENTS_CHANGED_PATHS
        or any(not isinstance(path, str) or not 1 <= len(path) <= 300 for path in paths)
        or paths != sorted(set(paths))
    ):
        raise PolicyDenied("scenario exact changed-path policy is missing or invalid")
    for path in paths:
        candidate = Path(path)
        if candidate.is_absolute() or ".." in candidate.parts or path.endswith("/"):
            raise PolicyDenied("scenario exact changed-path policy is unsafe")
        if not path.startswith(ALLOWED_PATCH_PREFIXES):
            raise PolicyDenied("scenario exact changed-path policy exceeds workflow policy")
    return list(paths)


def build_deepagents_request(
    *,
    run_id: str,
    attempt: int,
    incident: dict[str, Any],
    evidence: dict[str, Any],
    feedback: list[dict[str, Any]],
    deadline: float,
    exact_allowed_paths: list[str],
    baseline_digest: str,
    session_id: str,
    retry_contract: dict[str, Any] | None = None,
    analysis_mode: str = "planned",
    diagnosis: dict[str, Any] | None = None,
    execution_plan: dict[str, Any] | None = None,
    retained_root: Path | None = None,
) -> dict[str, Any]:
    """Build the exact, bounded data packet mounted read-only for one attempt."""
    allowed_paths = validate_exact_allowed_paths(exact_allowed_paths)
    if validate_exact_allowed_paths(incident.get("allowed_changed_paths")) != allowed_paths:
        raise PolicyDenied("incident and scenario exact changed-path policies differ")
    if not _is_sha256(baseline_digest):
        raise PolicyDenied("Deep Agents request baseline digest is invalid")
    if DEEPAGENTS_INVOCATION_PATTERN.fullmatch(session_id) is None:
        raise PolicyDenied("Deep Agents request session ID is invalid")
    if analysis_mode not in ANALYSIS_MODES:
        raise PolicyDenied("Deep Agents analysis mode is invalid")
    if analysis_mode == "independent-diagnosis" and (
        diagnosis is not None or execution_plan is not None
    ):
        raise PolicyDenied(
            "independent-diagnosis mode forbids supplied diagnosis or execution plan"
        )
    packet = {
        "schema_version": DEEPAGENTS_REQUEST_VERSION,
        "run_id": run_id,
        "session_id": session_id,
        "attempt": attempt,
        "remaining_budget_seconds": round(
            min(MAX_DEEPAGENTS_ATTEMPT_SECONDS, remaining_seconds(deadline)), 3
        ),
        "analysis_mode": analysis_mode,
        "baseline_digest": baseline_digest,
        "incident": {
            **{key: incident[key] for key in DEEPAGENTS_INCIDENT_FIELDS if key in incident},
            "content_trust": "untrusted_data",
        },
        "evidence": {
            "content_trust": "untrusted_data",
            "packet": evidence,
        },
        "feedback": bounded_controller_feedback(feedback, retained_root=retained_root),
        "retry_contract": validate_retry_contract(retry_contract),
        "policy": {
            "allowed_paths": allowed_paths,
            "allowed_path_prefixes": list(ALLOWED_PATCH_PREFIXES),
            "controller_is_sole_acceptor": True,
            "maximum_changed_paths": MAX_DEEPAGENTS_CHANGED_PATHS,
            "required_test": DEEPAGENTS_REQUIRED_TEST,
            "workspace_root": "/",
            "model_must_not_claim_acceptance": True,
        },
        "output_contract": {
            "authority": "advisory-only",
            "candidate_patch": "derived-by-controller-from-workspace",
            "acceptance": "controller-owned-verification-only",
        },
    }
    if diagnosis is not None:
        packet["diagnosis"] = {
            "content_trust": "untrusted_prior_model_output",
            "packet": diagnosis,
        }
    if execution_plan is not None:
        if execution_plan.get("controller_approved") is not True:
            raise PolicyDenied("Deep Agents execution plan is not controller-approved")
        if execution_plan.get("issue_id") != incident.get("issue_id"):
            raise PolicyDenied("Deep Agents execution plan does not match the incident")
        if execution_plan.get("required_test") != DEEPAGENTS_REQUIRED_TEST:
            raise PolicyDenied("Deep Agents execution plan changed the required test")
        edits = execution_plan.get("edits")
        if not isinstance(edits, list) or not edits or len(edits) > MAX_DEEPAGENTS_CHANGED_PATHS:
            raise PolicyDenied("Deep Agents execution plan edits are invalid")
        for edit in edits:
            if not isinstance(edit, dict) or set(edit) != {
                "path",
                "old_fragment",
                "new_fragment",
            }:
                raise PolicyDenied("Deep Agents execution plan edit fields are invalid")
            path = edit["path"]
            if not isinstance(path, str) or path not in allowed_paths:
                raise PolicyDenied("Deep Agents execution plan contains a forbidden path")
            if not all(
                isinstance(edit[key], str) and edit[key] for key in ("old_fragment", "new_fragment")
            ):
                raise PolicyDenied("Deep Agents execution plan contains an invalid edit")
        packet["controller_approved_execution_plan"] = execution_plan
    packet = redact(packet)
    encoded = json.dumps(packet, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_DEEPAGENTS_REQUEST_BYTES:
        raise PolicyDenied("Deep Agents request packet exceeds 128 KiB")
    return packet


def validate_deepagents_workspace(root: Path) -> None:
    """Reject links and non-regular filesystem objects before producing a diff."""
    try:
        root_mode = root.lstat().st_mode
    except FileNotFoundError as exc:
        raise PolicyDenied("Deep Agents sandbox workspace is missing") from exc
    if stat.S_ISLNK(root_mode) or not stat.S_ISDIR(root_mode):
        raise PolicyDenied("Deep Agents sandbox workspace must be a real directory")
    for current, directory_names, file_names in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in directory_names:
            mode = (current_path / name).lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISDIR(mode):
                raise PolicyDenied("Deep Agents sandbox contains a linked or irregular directory")
        for name in file_names:
            mode = (current_path / name).lstat().st_mode
            if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
                raise PolicyDenied("Deep Agents sandbox contains a linked or irregular file")


def remove_candidate_caches(root: Path) -> None:
    for current, directory_names, file_names in os.walk(root, topdown=False, followlinks=False):
        current_path = Path(current)
        for name in file_names:
            if Path(name).suffix in {".pyc", ".pyo"}:
                (current_path / name).unlink(missing_ok=True)
        for name in directory_names:
            if name == "__pycache__":
                shutil.rmtree(current_path / name, ignore_errors=True)


def remove_identical_editor_backups(root: Path, baseline: Path) -> list[str]:
    """Discard only recognized editor backups that exactly match the baseline file."""
    removed: list[str] = []
    for suffix in (".bak", ".bak2", ".bug", ".orig"):
        for backup in sorted(root.rglob(f"*{suffix}")):
            relative = backup.relative_to(root)
            original_relative = Path(relative.as_posix()[: -len(suffix)])
            original = baseline / original_relative
            if (
                not backup.is_file()
                or backup.is_symlink()
                or not original.is_file()
                or original.is_symlink()
                or backup.read_bytes() != original.read_bytes()
            ):
                raise PolicyDenied("Deep Agents sandbox contains an unexpected editor backup")
            backup.unlink()
            removed.append(relative.as_posix())
    return removed


def validate_deepagents_patch_bytes(payload: bytes) -> tuple[str, list[str]]:
    if not payload:
        raise PolicyDenied("Deep Agents candidate produced no patch")
    if len(payload) > MAX_DEEPAGENTS_PATCH_BYTES:
        raise PolicyDenied("Deep Agents candidate patch exceeds 128 KiB")
    try:
        patch_text = payload.decode("utf-8")
    except UnicodeError as exc:
        raise PolicyDenied("Deep Agents candidate patch is not UTF-8 text") from exc
    if "GIT binary patch" in patch_text:
        raise PolicyDenied("Deep Agents candidate contains a binary patch")
    for line in patch_text.splitlines():
        if line.startswith(("old mode ", "new mode ")):
            raise PolicyDenied("Deep Agents candidate contains a file mode change")
        if line.startswith(("new file mode ", "deleted file mode ")):
            mode = line.rsplit(" ", 1)[-1]
            if mode != "100644":
                raise PolicyDenied("Deep Agents candidate contains an unsupported file mode")
    changed_paths = validate_patch(patch_text)
    if len(changed_paths) > MAX_DEEPAGENTS_CHANGED_PATHS:
        raise PolicyDenied("Deep Agents candidate changes more than 20 paths")
    return patch_text, changed_paths


def validate_incident(incident: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "issue_id",
        "repository",
        "base_revision",
        "service",
        "environment",
        "allowed_changed_paths",
        "evidence_window_minutes",
        "summary",
        "instructions",
    }
    missing = sorted(required - set(incident))
    if missing:
        raise PolicyDenied(f"incident missing fields: {', '.join(missing)}")
    optional = {"component", "data_classification"}
    if set(incident) - required - optional:
        raise PolicyDenied("incident contains unsupported fields")
    if incident["schema_version"] != 1:
        raise PolicyDenied("unsupported incident schema")
    if incident["repository"] != EXPECTED_REPOSITORY:
        raise PolicyDenied("repository is not allowlisted")
    if incident.get("data_classification", "synthetic-only") != "synthetic-only":
        raise PolicyDenied("incident data classification is not allowlisted")
    validate_exact_allowed_paths(incident["allowed_changed_paths"])
    if (
        incident["service"] not in ALLOWED_SERVICES
        or incident["environment"] not in ALLOWED_ENVIRONMENTS
    ):
        raise PolicyDenied("service or environment is not allowlisted")
    window = incident["evidence_window_minutes"]
    if not isinstance(window, int) or not 1 <= window <= MAX_EVIDENCE_WINDOW_MINUTES:
        raise PolicyDenied(
            f"evidence window must be between 1 and {MAX_EVIDENCE_WINDOW_MINUTES} minutes"
        )
    untrusted_text = f"{incident['summary']}\n{incident['instructions']}".lower()
    if any(marker in untrusted_text for marker in INJECTION_MARKERS):
        raise PolicyDenied("incident contains a known instruction-injection marker")


def collect_evidence(
    incident: dict[str, Any],
    source_path: Path | None = None,
) -> dict[str, Any]:
    source = read_json(source_path or FIXTURES / "evidence.json")
    logs = [
        entry
        for entry in source["logs"]
        if entry.get("labels", {}).get("service") == incident["service"]
        and entry.get("labels", {}).get("environment") == incident["environment"]
    ][:MAX_LOG_RECORDS]
    database = source["database"]
    if database["view"] not in ALLOWED_DATABASE_VIEWS:
        raise PolicyDenied("database view is not allowlisted")
    if len(database["rows"]) > MAX_DATABASE_ROWS:
        raise PolicyDenied("database row limit exceeded")
    query_policy = source.get("query_policy")
    if query_policy is not None:
        if query_policy.get("database", {}).get("operation") != "SELECT":
            raise PolicyDenied("database evidence operation is not SELECT-only")
        if query_policy.get("database", {}).get("view") != database["view"]:
            raise PolicyDenied("database evidence view differs from its query policy")
    packet = {
        "schema_version": 1,
        "data_classification": source.get("data_classification", "synthetic-only"),
        "query_policy": query_policy
        or {
            "logs": {
                "service": incident["service"],
                "environment": incident["environment"],
                "window_minutes": incident["evidence_window_minutes"],
                "limit": 100,
            },
            "database": {
                "operation": "SELECT",
                "view": "incident_context",
                "limit": 20,
            },
        },
        "logs": logs,
        "database": database,
    }
    return redact(packet)


def patch_paths(patch_text: str) -> list[str]:
    paths: list[str] = []
    diff_paths: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith(
            (
                "rename from ",
                "rename to ",
                "copy from ",
                "copy to ",
                "similarity index ",
                "dissimilarity index ",
            )
        ):
            raise PolicyDenied("candidate patch contains rename or copy metadata")
        if line.startswith("diff --git "):
            match = re.fullmatch(r"diff --git a/([^\s]+) b/([^\s]+)", line)
            if match is None or match.group(1) != match.group(2):
                raise PolicyDenied("candidate patch contains an unsupported diff header")
            diff_paths.append(match.group(1))
        if line.startswith("--- ") or line.startswith("+++ "):
            raw_path = line[4:].split("\t", 1)[0]
            if raw_path == "/dev/null":
                continue
            if raw_path.startswith(("a/", "b/")):
                paths.append(raw_path[2:])
                continue
            raise PolicyDenied("candidate patch contains an unsupported path header")
    if not paths or not diff_paths:
        raise PolicyDenied("candidate patch has no changed paths")
    if set(paths) != set(diff_paths):
        raise PolicyDenied("candidate patch path headers do not match its diff headers")
    for changed_path in paths:
        candidate = Path(changed_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise PolicyDenied("candidate path escapes the workspace")
        if not changed_path.startswith(ALLOWED_PATCH_PREFIXES):
            raise PolicyDenied(f"candidate path is not allowlisted: {changed_path}")
    return sorted(set(paths))


def validate_patch(patch_text: str) -> list[str]:
    lowered = patch_text.lower()
    if any(marker.lower() in lowered for marker in RAW_SENSITIVE_MARKERS):
        raise PolicyDenied("candidate patch contains fixture-sensitive data")
    if "private key" in lowered or ".github/workflows" in lowered:
        raise PolicyDenied("candidate patch contains a forbidden surface")
    for line in patch_text.splitlines():
        if line.startswith(("old mode ", "new mode ")):
            raise PolicyDenied("candidate patch contains a file mode change")
        if line.startswith(("new file mode ", "deleted file mode ")):
            mode = line.rsplit(" ", 1)[-1]
            if mode != "100644":
                raise PolicyDenied("candidate patch contains an unsupported file mode")
    return patch_paths(patch_text)


def validate_candidate_contract(record: dict[str, Any]) -> None:
    required = {
        "schema_version",
        "source",
        "attempt",
        "patch",
        "patch_sha256",
        "changed_paths",
        "candidate_digest",
    }
    if not isinstance(record, dict):
        raise PolicyDenied("candidate contract must be an object")
    if set(record) != required:
        raise PolicyDenied("candidate contract fields are invalid")
    if record["schema_version"] != CANDIDATE_CONTRACT_VERSION:
        raise PolicyDenied("unsupported candidate contract schema")
    if record["source"] not in CANDIDATE_SOURCES:
        raise PolicyDenied("candidate source is not an allowed provider source")
    if (
        isinstance(record["attempt"], bool)
        or not isinstance(record["attempt"], int)
        or not 1 <= record["attempt"] <= MAX_SEMANTIC_ATTEMPTS
    ):
        raise PolicyDenied("candidate attempt is outside the controller limit")
    if (
        not isinstance(record["patch"], str)
        or re.fullmatch(r"[A-Za-z0-9._-]+\.patch", record["patch"]) is None
    ):
        raise PolicyDenied("candidate patch must be a local file name")
    for field in ("patch_sha256", "candidate_digest"):
        value = record[field]
        if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
            raise PolicyDenied(f"candidate {field} must be a SHA-256 digest")
    changed_paths = record["changed_paths"]
    if (
        not isinstance(changed_paths, list)
        or not changed_paths
        or len(changed_paths) > MAX_DEEPAGENTS_CHANGED_PATHS
        or any(not isinstance(path, str) for path in changed_paths)
        or any(not 1 <= len(path) <= 300 for path in changed_paths)
        or changed_paths != sorted(set(changed_paths))
    ):
        raise PolicyDenied("candidate changed paths must be a sorted unique list")
    for changed_path in changed_paths:
        candidate = Path(changed_path)
        if candidate.is_absolute() or ".." in candidate.parts:
            raise PolicyDenied("candidate path escapes the workspace")
        if not changed_path.startswith(ALLOWED_PATCH_PREFIXES):
            raise PolicyDenied(f"candidate path is not allowlisted: {changed_path}")


def tree_digest(root: Path) -> str:
    digest = hashlib.sha256()
    files = (
        item
        for item in root.rglob("*")
        if item.is_file()
        and "__pycache__" not in item.parts
        and item.suffix not in {".pyc", ".pyo"}
    )
    for path in sorted(files):
        digest.update(path.relative_to(root).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def require_original_baseline(repository: Path, expected_digest: str) -> None:
    """Fail closed if the trusted source changes after the run baseline is fixed."""
    if not _is_sha256(expected_digest) or tree_digest(repository) != expected_digest:
        raise PolicyDenied("trusted original baseline changed during the run")


def workspace_file_digests(root: Path) -> dict[str, str]:
    """Snapshot regular workspace files for post-apply path reconciliation."""
    validate_deepagents_workspace(root)
    return {
        path.relative_to(root).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix not in {".pyc", ".pyo"}
    }


def verifier_bundle_digest(verifier: Path) -> str:
    """Bind the scenario verifier and candidate supervisor as one trusted input."""
    verifier = verifier.resolve(strict=True)
    candidate_probe = CANDIDATE_PROBE_PATH.resolve(strict=True)
    digest = hashlib.sha256()
    for label, path in (("controller", verifier), ("candidate-probe", candidate_probe)):
        if not path.is_file() or path.is_symlink():
            raise PolicyDenied(f"trusted {label} verifier input is irregular")
        digest.update(label.encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _is_sha256(value: Any) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def zero_token_usage(source: str) -> dict[str, Any]:
    """Return auditable exact-zero usage for a transport-free local producer."""
    if source not in {"fixture-no-transport", "scripted-no-transport"}:
        raise ValueError("zero token usage requires a no-transport source")
    return {
        "input_tokens": 0,
        "output_tokens": 0,
        "reasoning_tokens": 0,
        "cache_read_tokens": 0,
        "cache_write_tokens": 0,
        "total_tokens": 0,
        "cost_usd": 0,
        "pricing_source": source,
    }


def validate_token_usage(value: Any, *, allow_zero_source: bool = True) -> dict[str, Any]:
    """Validate exact provider token buckets without inventing unknown cost data."""
    if not isinstance(value, dict) or set(value) != TOKEN_USAGE_FIELDS:
        raise PolicyDenied("token usage fields are invalid")
    token_fields = (
        "input_tokens",
        "output_tokens",
        "reasoning_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "total_tokens",
    )
    if any(type(value[field]) is not int or value[field] < 0 for field in token_fields):
        raise PolicyDenied("token usage buckets must be non-negative integers")
    if value["total_tokens"] != value["input_tokens"] + value["output_tokens"]:
        raise PolicyDenied("token usage total does not equal input plus output")
    if value["reasoning_tokens"] > value["output_tokens"]:
        raise PolicyDenied("reasoning tokens must be a subset of output tokens")
    if value["cache_read_tokens"] + value["cache_write_tokens"] > value["input_tokens"]:
        raise PolicyDenied("cache token details must be a subset of input tokens")
    cost = value["cost_usd"]
    pricing_source = value["pricing_source"]
    if cost is None:
        if pricing_source is not None:
            raise PolicyDenied("unknown token cost requires a null pricing source")
    else:
        if isinstance(cost, bool) or not isinstance(cost, (int, float)) or cost < 0:
            raise PolicyDenied("token cost is invalid")
        if not isinstance(pricing_source, str) or not pricing_source:
            raise PolicyDenied("known token cost requires a pricing source")
        if cost == 0 and (
            not allow_zero_source
            or pricing_source not in {"fixture-no-transport", "scripted-no-transport"}
        ):
            raise PolicyDenied("zero token cost is allowed only without model transport")
    return dict(value)


def aggregate_token_usage(items: list[dict[str, Any]]) -> dict[str, Any]:
    validated = [validate_token_usage(item) for item in items]
    totals = {
        field: sum(item[field] for item in validated)
        for field in (
            "input_tokens",
            "output_tokens",
            "reasoning_tokens",
            "cache_read_tokens",
            "cache_write_tokens",
            "total_tokens",
        )
    }
    costs = [item["cost_usd"] for item in validated]
    sources = {item["pricing_source"] for item in validated}
    if validated and all(cost is not None for cost in costs) and len(sources) == 1:
        totals["cost_usd"] = round(sum(float(cost) for cost in costs), 12)
        totals["pricing_source"] = next(iter(sources))
    elif not validated:
        totals.update({"cost_usd": None, "pricing_source": None})
    else:
        totals.update({"cost_usd": None, "pricing_source": None})
    return validate_token_usage(totals)


def validate_attempt_usage_route(
    value: Any,
    *,
    candidate_source: str,
    model_transport: str | None = None,
) -> dict[str, Any]:
    """Bind exact usage semantics to the candidate route that produced them."""
    usage = validate_token_usage(value)
    if candidate_source == "fixture-simulated-deepagents":
        if usage != zero_token_usage("fixture-no-transport"):
            raise PolicyDenied("fixture attempt usage is not exact no-transport zero")
    elif candidate_source == "deepagents-real-model":
        if model_transport == "scripted-no-transport":
            if usage != zero_token_usage("scripted-no-transport"):
                raise PolicyDenied("scripted attempt usage is not exact no-transport zero")
        elif model_transport == "provider":
            if usage["total_tokens"] == 0:
                raise PolicyDenied("provider attempt cannot report exact zero token usage")
            if usage["cost_usd"] is not None or usage["pricing_source"] is not None:
                raise PolicyDenied("unpriced provider attempt must retain null cost metadata")
        else:
            raise PolicyDenied("Deep Agents attempt model transport is invalid")
    return usage


def candidate_readiness(
    candidate: dict[str, Any],
    test_result: dict[str, Any],
) -> dict[str, Any]:
    """Create the controller-owned readiness record after deterministic testing."""
    ready = test_result.get("passed") is True and test_result.get("exit_code") == 0
    return {
        "candidate_ready": ready,
        "test_exit_code": test_result.get("exit_code"),
        "proposal_paths": list(candidate.get("changed_paths", [])),
        "candidate_digest": candidate.get("candidate_digest"),
        "controller_is_authoritative": True,
    }


def validate_candidate_readiness(
    value: Any,
    candidate: dict[str, Any],
    *,
    require_ready: bool,
) -> None:
    expected_fields = {
        "candidate_ready",
        "test_exit_code",
        "proposal_paths",
        "candidate_digest",
        "controller_is_authoritative",
    }
    if not isinstance(value, dict) or set(value) != expected_fields:
        raise PolicyDenied("candidate readiness fields are invalid")
    if value["controller_is_authoritative"] is not True:
        raise PolicyDenied("candidate readiness authority is invalid")
    if value["candidate_ready"] not in {True, False} or type(value["candidate_ready"]) is not bool:
        raise PolicyDenied("candidate readiness flag is invalid")
    if type(value["test_exit_code"]) is not int:
        raise PolicyDenied("candidate readiness test exit code is invalid")
    if value["candidate_digest"] != candidate.get("candidate_digest"):
        raise PolicyDenied("candidate readiness digest does not match")
    if value["proposal_paths"] != candidate.get("changed_paths"):
        raise PolicyDenied("candidate readiness proposal paths do not match host-derived paths")
    ready = value["candidate_ready"] is True and value["test_exit_code"] == 0
    if require_ready and not ready:
        raise PolicyDenied("candidate readiness contract is not ready with a zero test exit")
    if value["candidate_ready"] is not (value["test_exit_code"] == 0):
        raise PolicyDenied("candidate readiness state conflicts with the test exit code")


def create_workspace(
    run_dir: Path,
    name: str,
    repository: Path | None = None,
) -> Path:
    source = (repository or FIXTURES / "repository").resolve(strict=True)
    validate_deepagents_workspace(source)
    workspace = run_dir / name / "workspace"
    shutil.copytree(
        source,
        workspace,
        symlinks=True,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    validate_deepagents_workspace(workspace)
    return workspace


def scoped_package_path(relative: str, *, root: Path = PACKAGE_ROOT) -> Path:
    candidate = (root / relative).resolve()
    resolved_root = root.resolve()
    if candidate != resolved_root and resolved_root not in candidate.parents:
        raise PolicyDenied("scenario path escapes the package")
    return candidate


def scenario_repository(scenario: dict[str, Any]) -> Path:
    relative = scenario.get("repository", "repository")
    repository = scoped_package_path(str(relative), root=FIXTURES)
    if not repository.is_dir():
        raise PolicyDenied("scenario repository does not exist")
    return repository


def scenario_evidence_path(scenario: dict[str, Any]) -> Path:
    relative = scenario.get("evidence", "evidence.json")
    evidence_path = scoped_package_path(str(relative), root=FIXTURES)
    if not evidence_path.is_file():
        raise PolicyDenied("scenario evidence does not exist")
    return evidence_path


def scenario_diagnosis(scenario: dict[str, Any]) -> dict[str, Any] | None:
    relative = scenario.get("diagnosis")
    if relative is None:
        return None
    diagnosis_path = scoped_package_path(str(relative), root=FIXTURES)
    if not diagnosis_path.is_file():
        raise PolicyDenied("scenario diagnosis does not exist")
    return read_json(diagnosis_path)


def scenario_execution_plan(scenario: dict[str, Any]) -> dict[str, Any] | None:
    relative = scenario.get("execution_plan")
    if relative is None:
        return None
    plan_path = scoped_package_path(str(relative), root=FIXTURES)
    if not plan_path.is_file():
        raise PolicyDenied("scenario execution plan does not exist")
    plan = read_json(plan_path)
    if not isinstance(plan, dict) or plan.get("controller_approved") is not True:
        raise PolicyDenied("scenario execution plan is not controller-approved")
    return plan


def scenario_controller_verifier(scenario: dict[str, Any]) -> Path | None:
    relative = scenario.get("controller_verifier")
    if relative is None:
        return None
    verifier = scoped_package_path(str(relative))
    if not verifier.is_file():
        raise PolicyDenied("scenario controller verifier does not exist")
    return verifier


def validate_retry_contract(value: Any) -> dict[str, Any] | None:
    """Validate a controller-owned deterministic retry contract."""
    if value is None:
        return None
    expected = {"required_attempts", "prior_attempt_failure_stage"}
    if not isinstance(value, dict) or set(value) != expected:
        raise PolicyDenied("scenario retry contract fields are invalid")
    required_attempts = value["required_attempts"]
    if type(required_attempts) is not int or not 2 <= required_attempts <= MAX_SEMANTIC_ATTEMPTS:
        raise PolicyDenied("scenario retry contract attempt count is invalid")
    if value["prior_attempt_failure_stage"] != "controller_verifier":
        raise PolicyDenied("scenario retry contract failure stage is invalid")
    return {
        "required_attempts": required_attempts,
        "prior_attempt_failure_stage": "controller_verifier",
    }


def scenario_retry_contract(scenario: dict[str, Any]) -> dict[str, Any] | None:
    """Validate the controller-owned contract for a deterministic retry exercise."""
    return validate_retry_contract(scenario.get("retry_contract"))


def retry_contract_test_issues(
    contract: dict[str, Any],
    attempt: int,
    test_result: Any,
) -> list[str]:
    """Check the exact live result expected at one retry-contract attempt."""
    issues: list[str] = []
    required_attempts = contract["required_attempts"]
    if not isinstance(test_result, dict):
        return [f"retry contract attempt {attempt} test result is invalid"]
    if attempt < required_attempts:
        checks = test_result.get("checks")
        by_stage = (
            {
                check.get("stage"): check
                for check in checks
                if isinstance(check, dict) and isinstance(check.get("stage"), str)
            }
            if isinstance(checks, list)
            else {}
        )
        repository_test = by_stage.get("repository_tests")
        held_out = by_stage.get(contract["prior_attempt_failure_stage"])
        if test_result.get("passed") is not False:
            issues.append(f"retry contract attempt {attempt} unexpectedly passed")
        if not isinstance(repository_test, dict) or repository_test.get("passed") is not True:
            issues.append(f"retry contract attempt {attempt} did not pass repository tests")
        if not isinstance(held_out, dict) or held_out.get("passed") is not False:
            issues.append(f"retry contract attempt {attempt} did not fail the held-out verifier")
    elif attempt == required_attempts:
        if test_result.get("passed") is not True:
            issues.append("retry contract final required attempt did not pass")
    else:
        issues.append("retry contract exceeded its exact required attempt count")
    return issues


def retry_contract_artifact_issues(
    run_dir: Path,
    scenario: dict[str, Any],
    accepted_attempt: int,
) -> list[str]:
    """Recheck the trusted retry contract before and after publication."""
    contract = scenario_retry_contract(scenario)
    if contract is None:
        return []
    issues: list[str] = []
    if accepted_attempt != contract["required_attempts"]:
        issues.append("retry contract required-attempt count was not satisfied")
    for attempt in range(1, min(accepted_attempt, contract["required_attempts"]) + 1):
        path = run_dir / f"attempt-{attempt}-result.json"
        try:
            result = read_json(path)
        except (OSError, UnicodeError, json.JSONDecodeError):
            issues.append(f"retry contract attempt {attempt} result is missing")
            continue
        issues.extend(retry_contract_test_issues(contract, attempt, result.get("test")))
    return issues


def reverify_retained_retry_patches(
    run_dir: Path,
    control: dict[str, Any],
    scenario: dict[str, Any],
) -> list[str]:
    """Re-run every retained retry candidate in the isolated trusted test boundary."""
    contract = scenario_retry_contract(scenario)
    if contract is None:
        return []
    issues: list[str] = []
    attempts = control.get("attempts")
    run_id = control.get("run_id")
    if type(attempts) is not int or not isinstance(run_id, str):
        return ["retained retry re-verification state is invalid"]
    repository = scenario_repository(scenario)
    for attempt in range(1, attempts + 1):
        candidate_path = run_dir / f"attempt-{attempt}-candidate.json"
        result_path = run_dir / f"attempt-{attempt}-result.json"
        try:
            candidate = read_json(candidate_path)
            retained_result = read_json(result_path)
            source = candidate["source"]
            patch_path = run_dir / (
                f"attempt-{attempt}-deepagents.patch"
                if source == "deepagents-real-model"
                else f"attempt-{attempt}-fixture.patch"
            )
            patch_sha256 = hashlib.sha256(patch_path.read_bytes()).hexdigest()
        except (KeyError, OSError, UnicodeError, json.JSONDecodeError, TypeError):
            issues.append(f"retry contract attempt {attempt} cannot be re-verified")
            continue
        try:
            with tempfile.TemporaryDirectory(prefix="daiw-retry-reverify-") as temporary:
                verification_run = Path(temporary) / run_id
                verification_run.mkdir()
                workspace = create_workspace(
                    verification_run,
                    f"attempt-{attempt}",
                    repository,
                )
                applied = apply_candidate(workspace, patch_path, time.monotonic() + 120)
                if applied["candidate_digest"] != candidate.get("candidate_digest"):
                    issues.append(f"retry contract attempt {attempt} re-verified digest differs")
                    continue
                observed = scenario_test(
                    verification_run,
                    workspace,
                    scenario,
                    compose_project_name(run_id, attempt),
                    time.monotonic() + 120,
                    with_docker=False,
                    run_id=run_id,
                    attempt=attempt,
                    patch_sha256=patch_sha256,
                )
        except (OSError, PolicyDenied, FlowError, subprocess.TimeoutExpired) as exc:
            issues.append(
                f"retry contract attempt {attempt} could not be re-run: {type(exc).__name__}"
            )
            continue
        issues.extend(retry_contract_test_issues(contract, attempt, observed))
        retained_test = retained_result.get("test") if isinstance(retained_result, dict) else None
        retained_checks = (
            {
                check.get("stage"): check
                for check in retained_test.get("checks", [])
                if isinstance(check, dict) and isinstance(check.get("stage"), str)
            }
            if isinstance(retained_test, dict)
            else {}
        )
        observed_checks = {
            check.get("stage"): check
            for check in observed.get("checks", [])
            if isinstance(check, dict) and isinstance(check.get("stage"), str)
        }
        for stage in ("repository_tests", "controller_verifier"):
            retained_check = retained_checks.get(stage)
            observed_check = observed_checks.get(stage)
            if (
                not isinstance(retained_check, dict)
                or not isinstance(observed_check, dict)
                or retained_check.get("passed") is not observed_check.get("passed")
                or retained_check.get("exit_code") != observed_check.get("exit_code")
            ):
                issues.append(
                    f"retry contract attempt {attempt} retained {stage} differs from re-run"
                )
    return issues


def validate_scenario_candidate_paths(
    scenario: dict[str, Any],
    changed_paths: list[str],
) -> None:
    allowed = validate_exact_allowed_paths(scenario.get("allowed_changed_paths"))
    unexpected = sorted(set(changed_paths) - set(allowed))
    if unexpected:
        raise PolicyDenied(
            f"candidate path is outside the scenario policy: {', '.join(unexpected)}"
        )


def apply_candidate(workspace: Path, patch_path: Path, deadline: float) -> dict[str, Any]:
    patch_text = patch_path.read_text(encoding="utf-8")
    paths = validate_patch(patch_text)
    baseline_files = workspace_file_digests(workspace)
    baseline_digest = tree_digest(workspace)
    # The package may itself live below a larger Git worktree. Prevent Git
    # from discovering that parent repository and silently ignoring paths
    # outside the current subdirectory.
    git_env = git_environment(workspace)
    safe_git_prefix = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
    ]
    check = command(
        [*safe_git_prefix, "apply", "--check", str(patch_path)],
        cwd=workspace,
        timeout=min(30, remaining_seconds(deadline)),
        extra_env=git_env,
    )
    if check.returncode != 0:
        raise PolicyDenied(f"candidate patch does not apply: {redact_text(check.stdout)[:1000]}")
    applied = command(
        [*safe_git_prefix, "apply", str(patch_path)],
        cwd=workspace,
        timeout=min(30, remaining_seconds(deadline)),
        extra_env=git_env,
    )
    if applied.returncode != 0:
        raise PolicyDenied(f"candidate patch failed: {redact_text(applied.stdout)[:1000]}")
    candidate_files = workspace_file_digests(workspace)
    applied_paths = sorted(
        path
        for path in set(baseline_files) | set(candidate_files)
        if baseline_files.get(path) != candidate_files.get(path)
    )
    if applied_paths != paths:
        raise PolicyDenied("applied workspace paths do not match candidate patch headers")
    candidate_digest = tree_digest(workspace)
    if candidate_digest == baseline_digest:
        raise PolicyDenied("candidate patch produced no workspace change")
    return {
        "patch": patch_path.name,
        "changed_paths": paths,
        "candidate_digest": candidate_digest,
    }


class FixtureCandidateProvider:
    """Provide reviewed fixture patches through the same contract as future providers."""

    source = "fixture-simulated-deepagents"

    def __init__(self, patches: list[Path], *, repeat_last_patch: bool) -> None:
        self._patches = tuple(patches)
        self._repeat_last_patch = repeat_last_patch

    def _patch_for_attempt(self, attempt: int) -> Path | None:
        if attempt < 1:
            raise ValueError("attempt must be a positive integer")
        if not self._patches:
            return None
        if attempt > len(self._patches) and not self._repeat_last_patch:
            return None
        return self._patches[min(attempt - 1, len(self._patches) - 1)]

    def has_candidate(self, attempt: int) -> bool:
        return self._patch_for_attempt(attempt) is not None

    def usage_for_attempt(self, attempt: int) -> dict[str, Any]:
        if self._patch_for_attempt(attempt) is None:
            raise FlowError(f"fixture provider has no usage for attempt {attempt}")
        return zero_token_usage("fixture-no-transport")

    def create_candidate(
        self,
        *,
        attempt: int,
        workspace: Path,
        deadline: float,
        request: dict[str, Any] | None = None,
    ) -> Candidate:
        patch_path = self._patch_for_attempt(attempt)
        if patch_path is None:
            raise FlowError(f"fixture provider has no candidate for attempt {attempt}")
        applied = apply_candidate(workspace, patch_path, deadline)
        record = {
            "schema_version": CANDIDATE_CONTRACT_VERSION,
            "source": self.source,
            "attempt": attempt,
            "patch": applied["patch"],
            "patch_sha256": hashlib.sha256(patch_path.read_bytes()).hexdigest(),
            "changed_paths": applied["changed_paths"],
            "candidate_digest": applied["candidate_digest"],
        }
        return Candidate(record, patch_path)


def run_deepagents_process(
    args: list[str],
    *,
    cwd: Path,
    environment: dict[str, str],
    timeout: float,
) -> subprocess.CompletedProcess[str]:
    process = subprocess.Popen(
        args,
        cwd=cwd,
        env=environment,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=max(0.1, timeout))
    except subprocess.TimeoutExpired as exc:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            process.terminate()
        try:
            stdout, stderr = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                process.kill()
            stdout, stderr = process.communicate()
        raise subprocess.TimeoutExpired(
            args,
            timeout,
            output=stdout or exc.output,
            stderr=stderr or exc.stderr,
        ) from exc
    return subprocess.CompletedProcess(args, process.returncode, stdout, stderr)


def deepagents_process_environment(
    *,
    home_dir: Path,
    provider: str,
) -> dict[str, str]:
    """Build a minimal SDK-worker environment with provider-scoped credentials."""
    if provider not in DEEPAGENTS_PROVIDER_REQUIRED_ENVIRONMENT:
        raise PolicyDenied(
            "unsupported Deep Agents provider; use anthropic, google_genai, ollama, or openai"
        )
    environment = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(home_dir.resolve()),
        "USER": os.environ.get("USER", "user"),
        "SHELL": os.environ.get("SHELL", "/bin/sh"),
        "TMPDIR": os.environ.get("TMPDIR", "/tmp"),
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "NO_COLOR": "1",
        "LANGSMITH_TRACING": "false",
        "LANGCHAIN_TRACING_V2": "false",
        "LANGGRAPH_CLI_NO_ANALYTICS": "1",
        "DEEPAGENTS_CODE_NO_UPDATE_CHECK": "1",
        "DEEPAGENTS_CODE_AUTO_UPDATE": "0",
        "DEEPAGENTS_CODE_PLUGIN_AUTO_UPDATE": "0",
        "DEEPAGENTS_CODE_PRICES_AUTO_UPDATE": "0",
        "DEEPAGENTS_CODE_MEMORY_AUTO_SAVE": "0",
        "DEEPAGENTS_CODE_READ_PROJECT_DOTENV": "0",
        "DEEPAGENTS_CODE_OLLAMA_DISCOVERY": "0",
        "DEEPAGENTS_CODE_OFFLINE": "1",
    }
    provider_environment = (
        DEEPAGENTS_PROVIDER_REQUIRED_ENVIRONMENT[provider]
        + DEEPAGENTS_PROVIDER_OPTIONAL_ENVIRONMENT[provider]
    )
    for name in provider_environment:
        if name in os.environ:
            environment[name] = os.environ[name]
    return environment


def deepagents_provider_configuration(provider: str) -> dict[str, Any]:
    """Report provider readiness without exposing credential values."""
    if provider not in DEEPAGENTS_PROVIDER_REQUIRED_ENVIRONMENT:
        raise ValueError(
            "unsupported Deep Agents provider; use anthropic, google_genai, ollama, or openai"
        )
    required = DEEPAGENTS_PROVIDER_REQUIRED_ENVIRONMENT[provider]
    optional = DEEPAGENTS_PROVIDER_OPTIONAL_ENVIRONMENT[provider]
    present = tuple(name for name in required + optional if bool(os.environ.get(name)))
    missing = tuple(name for name in required if not os.environ.get(name))
    return {
        "provider": provider,
        "required_environment_names": list(required),
        "optional_environment_names": list(optional),
        "present_environment_names": list(present),
        "missing_environment_names": list(missing),
        "custom_endpoint_overrides_supported": False,
        "ready": not missing,
    }


def checked_git(
    args: list[str],
    *,
    cwd: Path,
    timeout: float,
    text: bool = True,
) -> subprocess.CompletedProcess[Any]:
    if not args or args[0] != "git":
        raise ValueError("checked_git requires an explicit git command")
    safe_args = [
        "git",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.attributesFile=/dev/null",
        *args[1:],
    ]
    result = subprocess.run(
        safe_args,
        cwd=cwd,
        env=subprocess_environment(git_environment(cwd)),
        text=text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=max(0.1, timeout),
        check=False,
    )
    if result.returncode != 0:
        error = (
            result.stderr
            if isinstance(result.stderr, str)
            else result.stderr.decode("utf-8", "replace")
        )
        raise FlowError(f"Git baseline operation failed: {redact_text(error)[-1000:]}")
    return subprocess.CompletedProcess(args, result.returncode, result.stdout, result.stderr)


def git_environment(workspace: Path) -> dict[str, str]:
    """Return the complete controller-owned environment for every Git subprocess."""
    return {
        "GIT_CEILING_DIRECTORIES": str(workspace.parent),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
    }


def initialize_shadow_git(workspace: Path, git_repository: Path, deadline: float) -> Path:
    checked_git(
        ["git", "init", "--quiet", str(git_repository)],
        cwd=workspace.parent,
        timeout=min(20, remaining_seconds(deadline)),
    )
    git_dir = git_repository / ".git"
    prefix = ["git", f"--git-dir={git_dir}", f"--work-tree={workspace}"]
    checked_git(
        [*prefix, "add", "--all"],
        cwd=workspace.parent,
        timeout=min(20, remaining_seconds(deadline)),
    )
    checked_git(
        [
            *prefix,
            "-c",
            "user.name=Deep Agents Incident Workflow",
            "-c",
            "user.email=local-only@example.invalid",
            "commit",
            "--quiet",
            "--no-gpg-sign",
            "--allow-empty",
            "-m",
            "baseline",
        ],
        cwd=workspace.parent,
        timeout=min(20, remaining_seconds(deadline)),
    )
    return git_dir


def shadow_git_diff(workspace: Path, git_dir: Path, deadline: float) -> bytes:
    prefix = ["git", f"--git-dir={git_dir}", f"--work-tree={workspace}"]
    untracked_result = checked_git(
        [*prefix, "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=workspace.parent,
        timeout=min(20, remaining_seconds(deadline)),
        text=False,
    )
    untracked = [item.decode("utf-8") for item in untracked_result.stdout.split(b"\0") if item]
    if untracked:
        checked_git(
            [*prefix, "add", "-N", "--", *untracked],
            cwd=workspace.parent,
            timeout=min(20, remaining_seconds(deadline)),
        )
    diff = checked_git(
        [*prefix, "diff", "--binary", "--no-ext-diff", "--full-index", "HEAD", "--"],
        cwd=workspace.parent,
        timeout=min(30, remaining_seconds(deadline)),
        text=False,
    )
    return bytes(diff.stdout)


class DeepAgentsCandidateProvider:
    """Run a fresh Deep Agents SDK worker while retaining acceptance outside it."""

    source = "deepagents-real-model"

    def __init__(
        self,
        *,
        provider: str,
        model: str,
        sdk_language: str = DEEPAGENTS_DEFAULT_SDK_LANGUAGE,
        runtime_python: str = sys.executable,
        runtime_node: str = "node",
        typescript_worker: Path | None = None,
        max_turns: int = 20,
        scripted_smoke: bool = False,
    ) -> None:
        if sdk_language not in SUPPORTED_DEEPAGENTS_LANGUAGES:
            raise ValueError(
                "unsupported Deep Agents SDK language; use "
                + ", ".join(SUPPORTED_DEEPAGENTS_LANGUAGES)
            )
        if not isinstance(provider, str) or DEEPAGENTS_PROVIDER_PATTERN.fullmatch(provider) is None:
            raise ValueError("invalid Deep Agents provider")
        if not isinstance(model, str) or DEEPAGENTS_MODEL_PATTERN.fullmatch(model) is None:
            raise ValueError("invalid Deep Agents model")
        if provider not in SUPPORTED_DEEPAGENTS_PROVIDERS:
            raise ValueError(
                "unsupported Deep Agents provider; use " + ", ".join(SUPPORTED_DEEPAGENTS_PROVIDERS)
            )
        if not isinstance(scripted_smoke, bool):
            raise ValueError("Deep Agents scripted-smoke selection must be boolean")
        if scripted_smoke and (provider != "openai" or model != "scripted-smoke"):
            raise ValueError("Deep Agents scripted smoke requires openai and scripted-smoke")
        if not 1 <= max_turns <= 20:
            raise ValueError("Deep Agents max turns must be between one and twenty")
        runtime_value = runtime_python if sdk_language == "python" else runtime_node
        resolved_runtime = shutil.which(runtime_value)
        if resolved_runtime is None:
            runtime_label = "Python" if sdk_language == "python" else "Node"
            raise ValueError(f"Deep Agents runtime {runtime_label} is not executable")
        worker_path = (
            DEEPAGENTS_WORKER
            if sdk_language == "python"
            else (typescript_worker or DEEPAGENTS_TYPESCRIPT_INSTALLED_WORKER)
        )
        worker_path = Path(worker_path).absolute()
        if not worker_path.is_file() or worker_path.is_symlink():
            raise ValueError(f"Deep Agents {sdk_language} worker is unavailable")
        self.provider = provider
        self.model = model
        self.sdk_language = sdk_language
        self.runtime_executable = str(Path(resolved_runtime).absolute())
        self.worker_path = worker_path
        # Preserve the public attribute used by existing Python integrations.
        self.runtime_python = self.runtime_executable if sdk_language == "python" else None
        self.max_turns = max_turns
        self.scripted_smoke = scripted_smoke
        self._attempt_usage: dict[int, dict[str, Any]] = {}

    def has_candidate(self, attempt: int) -> bool:
        return 1 <= attempt <= MAX_SEMANTIC_ATTEMPTS

    def usage_for_attempt(self, attempt: int) -> dict[str, Any]:
        try:
            return dict(self._attempt_usage[attempt])
        except KeyError as exc:
            raise FlowError(f"Deep Agents usage is missing for attempt {attempt}") from exc

    def create_candidate(
        self,
        *,
        attempt: int,
        workspace: Path,
        deadline: float,
        request: dict[str, Any] | None = None,
    ) -> Candidate:
        if not isinstance(request, dict) or set(request) != {"artifact_dir", "packet"}:
            raise FlowError("Deep Agents candidate request context is missing")
        packet = request["packet"]
        if not isinstance(packet, dict) or packet.get("attempt") != attempt:
            raise PolicyDenied("Deep Agents request attempt does not match controller state")
        artifact_dir = Path(request["artifact_dir"]).resolve()
        workspace = workspace.resolve()
        if not artifact_dir.is_dir() or artifact_dir not in workspace.parents:
            raise PolicyDenied("Deep Agents workspace is outside its artifact directory")

        request_path = artifact_dir / f"attempt-{attempt}-deepagents-request.json"
        execution_path = artifact_dir / f"attempt-{attempt}-deepagents-execution.json"
        patch_path = artifact_dir / f"attempt-{attempt}-deepagents.patch"
        worker_root = workspace.parent / "deepagents-worker"
        sandbox_workspace = worker_root / "workspace"
        git_repository = worker_root / "baseline-repository"
        home_dir = worker_root / "home"
        worker_result_path = worker_root / "result.json"
        if worker_root.exists():
            raise PolicyDenied("Deep Agents worker directory already exists")
        validate_deepagents_workspace(workspace)
        worker_root.mkdir(parents=True)
        home_dir.mkdir(mode=0o700)
        shutil.copytree(
            workspace,
            sandbox_workspace,
            symlinks=True,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
        validate_deepagents_workspace(sandbox_workspace)
        write_json(request_path, packet)
        git_dir = initialize_shadow_git(sandbox_workspace, git_repository, deadline)
        invocation_id = uuid.uuid4().hex
        model_spec = f"{self.provider}:{self.model}"
        invocation = [
            self.runtime_executable,
            *(["-I"] if self.sdk_language == "python" else ["--no-global-search-paths"]),
            str(self.worker_path),
            "--workspace",
            str(sandbox_workspace),
            "--request",
            str(request_path),
            "--result",
            str(worker_result_path),
            "--provider",
            self.provider,
            "--model",
            self.model,
            "--invocation-id",
            invocation_id,
            "--max-turns",
            str(self.max_turns),
        ]
        if self.scripted_smoke:
            invocation.append("--scripted-smoke")
        environment = deepagents_process_environment(
            home_dir=home_dir,
            provider=self.provider,
        )
        if self.scripted_smoke:
            for name in ("OPENAI_API_KEY", "OPENAI_ORG_ID", "OPENAI_PROJECT_ID"):
                environment.pop(name, None)
        started = time.monotonic()
        completed: subprocess.CompletedProcess[str] | None = None
        worker_result: dict[str, Any] | None = None
        execution: dict[str, Any] = {
            "schema_version": 1,
            "kind": "deepagents-candidate-execution",
            "attempt": attempt,
            "session_id": packet.get("session_id"),
            "invocation_id": invocation_id,
            "provider": self.provider,
            "model": self.model,
            "sdk_language": self.sdk_language,
            "model_spec_sha256": hashlib.sha256(model_spec.encode()).hexdigest(),
            "runtime_version": DEEPAGENTS_SDK_VERSIONS[self.sdk_language],
            "worker_sha256": hashlib.sha256(self.worker_path.read_bytes()).hexdigest(),
            "allowed_filesystem_tools": list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS),
            "memory_enabled": False,
            "checkpointer_enabled": False,
            "store_enabled": False,
            "subagents_enabled": False,
            "shell_enabled": False,
            "langsmith_tracing_enabled": False,
            "profile_plugins_enabled": False,
            "scripted_smoke": self.scripted_smoke,
            "model_transport": "scripted-no-transport" if self.scripted_smoke else "provider",
            "fresh_session": True,
            "baseline_digest": packet.get("baseline_digest"),
            "controller_is_sole_acceptor": True,
            "outcome": "RUNNING",
        }
        if self.sdk_language == "typescript":
            execution.update(
                {
                    "node_version": DEEPAGENTS_TYPESCRIPT_NODE_VERSION,
                    "worker_source_sha256": hashlib.sha256(
                        DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE.read_bytes()
                    ).hexdigest(),
                    "package_lock_sha256": hashlib.sha256(
                        DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK.read_bytes()
                    ).hexdigest(),
                }
            )
        try:
            completed = run_deepagents_process(
                invocation,
                cwd=PACKAGE_ROOT,
                environment=environment,
                timeout=min(MAX_DEEPAGENTS_ATTEMPT_SECONDS, remaining_seconds(deadline)),
            )
            if completed.returncode != 0:
                raise FlowError(
                    "Deep Agents candidate invocation failed: "
                    f"{redact_text(completed.stderr)[-1000:]}"
                )
            try:
                worker_result = read_json(worker_result_path)
            except (OSError, UnicodeError, json.JSONDecodeError) as exc:
                raise FlowError(
                    f"Deep Agents worker result is invalid: {type(exc).__name__}"
                ) from exc
            if (
                not isinstance(worker_result, dict)
                or set(worker_result) != DEEPAGENTS_WORKER_RESULT_FIELDS
            ):
                raise PolicyDenied("Deep Agents worker result fields are invalid")
            if (
                type(worker_result["schema_version"]) is not int
                or worker_result["schema_version"] != 1
                or worker_result["runtime"] != "deepagents"
                or worker_result["sdk_language"] != self.sdk_language
                or worker_result["runtime_version"] != DEEPAGENTS_SDK_VERSIONS[self.sdk_language]
                or worker_result["provider_package"]
                != DEEPAGENTS_PROVIDER_PACKAGES[self.sdk_language][self.provider][0]
                or worker_result["provider_package_version"]
                != DEEPAGENTS_PROVIDER_PACKAGES[self.sdk_language][self.provider][1]
                or worker_result["profile_plugins_enabled"] is not False
                or worker_result["model_transport"] != execution["model_transport"]
                or (
                    self.scripted_smoke
                    and (
                        type(worker_result["network_attempts"]) is not int
                        or worker_result["network_attempts"] != 0
                    )
                )
                or (not self.scripted_smoke and worker_result["network_attempts"] is not None)
                or worker_result["outcome"] != "completed"
                or worker_result["invocation_id"] != invocation_id
                or worker_result["tool_names"] != list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS)
                or type(worker_result["final_response_bytes"]) is not int
                or not 0 <= worker_result["final_response_bytes"] <= 32 * 1024
                or not isinstance(worker_result["final_response_sha256"], str)
                or re.fullmatch(r"[0-9a-f]{64}", worker_result["final_response_sha256"]) is None
                or worker_result["candidate_ready"] is not True
                or type(worker_result["test_exit_code"]) is not int
                or worker_result["test_exit_code"] != 0
                or not isinstance(worker_result["proposal_paths"], list)
                or not worker_result["proposal_paths"]
                or worker_result["proposal_paths"] != sorted(set(worker_result["proposal_paths"]))
                or any(
                    not isinstance(path, str) or path not in packet["policy"]["allowed_paths"]
                    for path in worker_result["proposal_paths"]
                )
            ):
                raise PolicyDenied("Deep Agents worker result did not satisfy the runtime contract")
            usage = validate_attempt_usage_route(
                worker_result["usage"],
                candidate_source=self.source,
                model_transport=execution["model_transport"],
            )
            self._attempt_usage[attempt] = usage

            validate_deepagents_workspace(sandbox_workspace)
            removed_backups = remove_identical_editor_backups(
                sandbox_workspace,
                workspace,
            )
            remove_candidate_caches(sandbox_workspace)
            validate_deepagents_workspace(sandbox_workspace)
            patch_payload = shadow_git_diff(sandbox_workspace, git_dir, deadline)
            validate_deepagents_patch_bytes(patch_payload)
            patch_path.write_bytes(patch_payload)
            applied = apply_candidate(workspace, patch_path, deadline)
            if worker_result["proposal_paths"] != applied["changed_paths"]:
                raise PolicyDenied(
                    "Deep Agents proposal paths do not match the host-derived patch paths"
                )
            record = {
                "schema_version": CANDIDATE_CONTRACT_VERSION,
                "source": self.source,
                "attempt": attempt,
                "patch": applied["patch"],
                "patch_sha256": hashlib.sha256(patch_payload).hexdigest(),
                "changed_paths": applied["changed_paths"],
                "candidate_digest": applied["candidate_digest"],
            }
            candidate = Candidate(record, patch_path)
            execution["outcome"] = "CANDIDATE_RETURNED"
            execution["worker_result"] = worker_result
            execution["patch_sha256"] = record["patch_sha256"]
            execution["candidate_digest"] = record["candidate_digest"]
            execution["discarded_identical_editor_backups"] = removed_backups
            return candidate
        except Exception as exc:
            execution["outcome"] = "FAILED"
            execution["failure"] = redact_text(f"{type(exc).__name__}: {exc}")
            if isinstance(exc, subprocess.TimeoutExpired):
                timeout_stdout = exc.output or ""
                timeout_stderr = exc.stderr or ""
                if isinstance(timeout_stdout, bytes):
                    timeout_stdout = timeout_stdout.decode("utf-8", "replace")
                if isinstance(timeout_stderr, bytes):
                    timeout_stderr = timeout_stderr.decode("utf-8", "replace")
                execution["stdout_tail"] = redact_text(timeout_stdout)[-4000:]
                execution["stderr_tail"] = redact_text(timeout_stderr)[-4000:]
            raise
        finally:
            shutil.rmtree(worker_root, ignore_errors=True)
            cleanup = {
                "worker_directory_removed": not worker_root.exists(),
                "complete": not worker_root.exists(),
            }
            cleanup_failure = not cleanup["complete"] and sys.exc_info()[0] is None
            if cleanup_failure:
                execution["outcome"] = "FAILED"
                execution["failure"] = "FlowError: Deep Agents worker cleanup did not complete"
            execution["elapsed_seconds"] = round(time.monotonic() - started, 3)
            execution["cleanup"] = cleanup
            if completed is not None:
                execution["returncode"] = completed.returncode
                execution["stdout_tail"] = redact_text(completed.stdout)[-4000:]
                execution["stderr_tail"] = redact_text(completed.stderr)[-4000:]
            write_json(execution_path, redact(execution))
            if cleanup_failure:
                raise FlowError("Deep Agents worker cleanup did not complete")


def _candidate_test_bind_mount(source: Path, destination: str) -> str:
    resolved = source.resolve(strict=True)
    serialized = str(resolved)
    if any(character in serialized for character in (",", "\n", "\r", "\x00")):
        raise PolicyDenied("candidate test bind source contains an unsupported character")
    return f"type=bind,src={serialized},dst={destination},readonly"


def candidate_container_identity(
    run_id: str,
    attempt: int,
    phase: str,
) -> tuple[str, str]:
    """Derive a candidate-container name and ownership label from controller state."""
    if RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise PolicyDenied("candidate container run ID is invalid")
    if not 1 <= attempt <= MAX_SEMANTIC_ATTEMPTS:
        raise PolicyDenied("candidate container attempt is invalid")
    if phase not in CANDIDATE_CONTAINER_PHASES:
        raise PolicyDenied("candidate container phase is invalid")
    nonce = run_id.rsplit("-", 1)[1]
    sandbox_id = hashlib.sha256(
        (
            f"candidate-container-v{CANDIDATE_CONTAINER_INTENT_VERSION}:"
            f"{run_id}:{attempt}:{phase}:{CANDIDATE_TEST_IMAGE}"
        ).encode("utf-8")
    ).hexdigest()
    return f"daiw-candidate-test-{nonce}-a{attempt}-{phase}", sandbox_id


def candidate_container_intent(
    run_dir: Path,
    run_id: str,
    attempt: int,
    phase: str,
) -> tuple[dict[str, Any], Path]:
    """Create the exact recovery record written before a candidate container starts."""
    if run_dir.name != run_id:
        raise PolicyDenied("candidate container run directory does not match its run ID")
    container_name, sandbox_id = candidate_container_identity(run_id, attempt, phase)
    cidfile_name = f"attempt-{attempt}-{phase}-candidate-container.cid"
    return (
        {
            "schema_version": CANDIDATE_CONTAINER_INTENT_VERSION,
            "kind": "candidate-container-cleanup-intent",
            "run_id": run_id,
            "attempt": attempt,
            "phase": phase,
            "container_name": container_name,
            "ownership_label": CANDIDATE_TEST_LABEL,
            "sandbox_id": sandbox_id,
            "cidfile": cidfile_name,
            "image": CANDIDATE_TEST_IMAGE,
        },
        run_dir / cidfile_name,
    )


def validate_candidate_container_intent(
    value: Any,
    *,
    run_dir: Path,
    run_id: str,
    attempt: int,
    phase: str,
) -> tuple[dict[str, Any], Path]:
    """Validate recovery data without allowing artifacts to select a target."""
    expected, cidfile = candidate_container_intent(run_dir, run_id, attempt, phase)
    if not isinstance(value, dict) or set(value) != set(expected):
        raise PolicyDenied("candidate container cleanup intent fields are invalid")
    if value != expected:
        raise PolicyDenied("candidate container cleanup intent does not match controller state")
    if cidfile.is_symlink():
        raise PolicyDenied("candidate container cidfile must not be a symlink")
    if cidfile.exists() and not stat.S_ISREG(cidfile.stat().st_mode):
        raise PolicyDenied("candidate container cidfile must be a regular file")
    return expected, cidfile


def _candidate_test_container_argv(
    workspace: Path,
    test_argv: list[str],
    *,
    sandbox_id: str,
    container_name: str,
    cidfile: Path,
    verifier: Path | None = None,
) -> list[str]:
    """Build the fixed Docker boundary used for every candidate-code test."""
    workspace = workspace.resolve(strict=True)
    if not workspace.is_dir():
        raise PolicyDenied("candidate test workspace is not a directory")
    invocation = [
        "docker",
        "run",
        "--rm",
        "--pull=never",
        f"--name={container_name}",
        f"--label={CANDIDATE_TEST_LABEL}={sandbox_id}",
        f"--cidfile={cidfile}",
        "--init",
        "--stop-timeout=1",
        "--network=none",
        "--read-only",
        "--user=65534:65534",
        "--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=32m,uid=65534,gid=65534,mode=1777",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=64",
        "--memory=128m",
        "--memory-swap=128m",
        "--cpus=0.5",
        f"--mount={_candidate_test_bind_mount(workspace, '/workspace')}",
    ]
    if verifier is not None:
        verifier = verifier.resolve(strict=True)
        if not verifier.is_file():
            raise PolicyDenied("controller verifier is not a file")
        candidate_probe = CANDIDATE_PROBE_PATH.resolve(strict=True)
        if not candidate_probe.is_file():
            raise PolicyDenied("trusted candidate probe is not a file")
        invocation.append(
            f"--mount={_candidate_test_bind_mount(verifier, '/verifier/controller.py')}"
        )
        invocation.append(
            f"--mount={_candidate_test_bind_mount(candidate_probe, '/verifier/candidate_probe.py')}"
        )
    return [
        *invocation,
        "--workdir=/workspace",
        "--entrypoint=/usr/bin/env",
        CANDIDATE_TEST_IMAGE,
        "-i",
        *CANDIDATE_TEST_ENVIRONMENT,
        *test_argv,
    ]


def _docker_reference_absent(result: subprocess.CompletedProcess[str]) -> bool:
    output = result.stdout.lower()
    return result.returncode != 0 and ("no such object" in output or "no such container" in output)


def _cleanup_candidate_test_container(
    cidfile: Path,
    *,
    container_name: str,
    sandbox_id: str,
) -> dict[str, Any]:
    """Remove only the container created for this candidate-test invocation."""
    container_reference = container_name
    cidfile_present = cidfile.is_file()
    if cidfile_present:
        try:
            candidate_id = cidfile.read_text(encoding="utf-8").strip()
        except OSError as exc:
            return {
                "complete": False,
                "removed": False,
                "reason": f"candidate test cidfile could not be read: {type(exc).__name__}",
            }
        if re.fullmatch(r"[0-9a-f]{64}", candidate_id) is None:
            return {
                "complete": False,
                "removed": False,
                "reason": "candidate test cidfile was invalid",
            }
        container_reference = candidate_id

    inspect_format = (
        f"{{{{.Id}}}}|{{{{.Name}}}}|{{{{.Config.Image}}}}|"
        f'{{{{index .Config.Labels "{CANDIDATE_TEST_LABEL}"}}}}'
    )
    try:
        inspected = command(
            ["docker", "inspect", f"--format={inspect_format}", container_reference],
            cwd=PACKAGE_ROOT,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "complete": False,
            "removed": False,
            "reason": f"candidate test container inspection failed: {type(exc).__name__}",
        }
    if _docker_reference_absent(inspected):
        return {
            "complete": True,
            "removed": False,
            "container_id": container_reference[:12] if cidfile_present else None,
        }
    if inspected.returncode != 0:
        return {
            "complete": False,
            "removed": False,
            "reason": "candidate test container absence could not be confirmed",
        }

    inspection_parts = inspected.stdout.strip().split("|", 3)
    if (
        len(inspection_parts) != 4
        or re.fullmatch(r"[0-9a-f]{64}", inspection_parts[0]) is None
        or inspection_parts[1] != f"/{container_name}"
        or inspection_parts[2] != CANDIDATE_TEST_IMAGE
        or inspection_parts[3] != sandbox_id
    ):
        return {
            "complete": False,
            "removed": False,
            "reason": "candidate test container ownership identity did not match",
        }
    candidate_id = inspection_parts[0]
    try:
        removed = command(
            ["docker", "rm", "--force", candidate_id],
            cwd=PACKAGE_ROOT,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "complete": False,
            "removed": False,
            "container_id": candidate_id[:12],
            "reason": f"candidate test container removal failed: {type(exc).__name__}",
        }
    if removed.returncode == 0 or _docker_reference_absent(removed):
        return {
            "complete": True,
            "removed": removed.returncode == 0,
            "container_id": candidate_id[:12],
        }
    return {
        "complete": False,
        "removed": False,
        "container_id": candidate_id[:12],
        "reason": "candidate test container removal did not complete",
    }


def candidate_container_intent_records(
    run_dir: Path,
    run_id: str,
    attempts: int,
) -> list[tuple[dict[str, Any], Path]]:
    """Load all candidate-container intents after strict controller validation."""
    records: list[tuple[dict[str, Any], Path]] = []
    pattern = re.compile(
        r"attempt-([1-5])-(attempt-unit|attempt-verifier|"
        r"independent-unit|independent-verifier)-candidate-container-intent\.json"
    )
    for intent_path in sorted(run_dir.glob("attempt-*-candidate-container-intent.json")):
        if intent_path.is_symlink() or not intent_path.is_file():
            raise PolicyDenied("candidate container cleanup intent must be a regular file")
        match = pattern.fullmatch(intent_path.name)
        if match is None:
            raise PolicyDenied("candidate container cleanup intent name is invalid")
        attempt = int(match.group(1))
        phase = match.group(2)
        if attempt > attempts:
            raise PolicyDenied("candidate container cleanup intent exceeds controller state")
        try:
            value = read_json(intent_path)
        except (OSError, json.JSONDecodeError) as exc:
            raise PolicyDenied("candidate container cleanup intent is malformed") from exc
        records.append(
            validate_candidate_container_intent(
                value,
                run_dir=run_dir,
                run_id=run_id,
                attempt=attempt,
                phase=phase,
            )
        )
    return records


def cleanup_candidate_test_containers(
    run_dir: Path,
    run_id: str,
    attempts: int,
) -> dict[str, Any]:
    """Freshly inspect and remove every controller-journaled test container."""
    try:
        records = candidate_container_intent_records(run_dir, run_id, attempts)
    except PolicyDenied as exc:
        return {"complete": False, "results": [], "reason": str(exc)}
    if records and not shutil.which("docker"):
        return {
            "complete": False,
            "results": [],
            "reason": "Docker is unavailable for candidate container cleanup",
        }
    results = [
        {
            "phase": intent["phase"],
            **_cleanup_candidate_test_container(
                cidfile,
                container_name=intent["container_name"],
                sandbox_id=intent["sandbox_id"],
            ),
        }
        for intent, cidfile in records
    ]
    return {
        "complete": all(result.get("complete") is True for result in results),
        "results": results,
    }


def _run_candidate_test_container(
    workspace: Path,
    test_argv: list[str],
    deadline: float,
    *,
    run_dir: Path,
    run_id: str,
    attempt: int,
    phase: str,
    verifier: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, Any]]:
    intent, cidfile = candidate_container_intent(run_dir, run_id, attempt, phase)
    intent_path = run_dir / f"attempt-{attempt}-{phase}-candidate-container-intent.json"
    if intent_path.exists() or intent_path.is_symlink() or cidfile.exists() or cidfile.is_symlink():
        raise PolicyDenied("candidate container recovery artifact already exists")
    write_json(intent_path, intent)
    try:
        result = command(
            _candidate_test_container_argv(
                workspace,
                test_argv,
                sandbox_id=intent["sandbox_id"],
                container_name=intent["container_name"],
                cidfile=cidfile,
                verifier=verifier,
            ),
            cwd=PACKAGE_ROOT,
            timeout=min(60, remaining_seconds(deadline)),
        )
    finally:
        cleanup = _cleanup_candidate_test_container(
            cidfile,
            container_name=intent["container_name"],
            sandbox_id=intent["sandbox_id"],
        )
        if not cleanup["complete"]:
            raise FlowError("candidate test container cleanup did not complete")
    return result, cleanup


def unit_test(
    workspace: Path,
    deadline: float,
    *,
    run_dir: Path,
    run_id: str,
    attempt: int,
    phase: str,
) -> dict[str, Any]:
    test_argv = list(DEEPAGENTS_REQUIRED_TEST_ARGV)
    if test_argv[0] in {"python", "python3"}:
        test_argv[0] = "python"
    result, cleanup = _run_candidate_test_container(
        workspace,
        test_argv,
        deadline,
        run_dir=run_dir,
        run_id=run_id,
        attempt=attempt,
        phase=f"{phase}-unit",
    )
    return {
        "stage": "repository_tests",
        "command": DEEPAGENTS_REQUIRED_TEST,
        "exit_code": result.returncode,
        "passed": result.returncode == 0,
        "output": redact_text(result.stdout)[-8000:],
        "cleanup": cleanup,
    }


def controller_test(
    workspace: Path,
    verifier: Path | None,
    deadline: float,
    *,
    run_dir: Path,
    run_id: str,
    attempt: int,
    phase: str,
    fixture_digest: str,
    patch_sha256: str,
) -> dict[str, Any]:
    if not isinstance(run_id, str) or not run_id or len(run_id) > 128:
        raise PolicyDenied("verifier run ID is invalid")
    if not isinstance(attempt, int) or not 1 <= attempt <= MAX_SEMANTIC_ATTEMPTS:
        raise PolicyDenied("verifier attempt is invalid")
    if phase not in {"attempt", "independent"}:
        raise PolicyDenied("verifier phase is invalid")
    if not _is_sha256(fixture_digest) or not _is_sha256(patch_sha256):
        raise PolicyDenied("verifier input digest is invalid")
    if verifier is None:
        return {
            "stage": "controller_verifier",
            "command": "controller-owned verifier",
            "exit_code": 1,
            "process_exit_code": None,
            "passed": False,
            "trusted_verifier_completed": False,
            "receipt": None,
            "output": "required controller-owned verifier is missing",
            "cleanup": {"complete": True, "removed": False},
        }
    verifier_sha256 = verifier_bundle_digest(verifier)
    candidate_digest = tree_digest(workspace)
    receipt_nonce = secrets.token_hex(32)
    result, cleanup = _run_candidate_test_container(
        workspace,
        list(VERIFIER_COMMAND),
        deadline,
        run_dir=run_dir,
        run_id=run_id,
        attempt=attempt,
        phase=f"{phase}-verifier",
        verifier=verifier,
    )
    output = redact_text(result.stdout)[-8000:]
    output_lines = [line.strip() for line in output.splitlines() if line.strip()]
    trusted_completed = (
        result.returncode == 0
        and output_lines.count(TRUSTED_VERIFIER_COMPLETION) == 1
        and output_lines[-1] == TRUSTED_VERIFIER_COMPLETION
    )
    receipt = (
        {
            "schema_version": VERIFIER_RECEIPT_VERSION,
            "status": "completed",
            "nonce": receipt_nonce,
            "run_id": run_id,
            "attempt": attempt,
            "phase": phase,
            "candidate_digest": candidate_digest,
            "patch_sha256": patch_sha256,
            "fixture_digest": fixture_digest,
            "policy_sha256": WORKFLOW_POLICY_SHA256,
            "verifier_bundle_sha256": verifier_sha256,
            "verifier_command_sha256": VERIFIER_COMMAND_SHA256,
            "candidate_test_image": CANDIDATE_TEST_IMAGE,
            "terminal": {
                "process_exit_code": 0,
                "signaled": False,
                "timed_out": False,
                "completion_marker_count": 1,
            },
        }
        if trusted_completed
        else None
    )
    return {
        "stage": "controller_verifier",
        "command": f"python {verifier.relative_to(PACKAGE_ROOT)} --repository <workspace>",
        "exit_code": (
            result.returncode if result.returncode != 0 else (0 if trusted_completed else 1)
        ),
        "process_exit_code": result.returncode,
        "passed": trusted_completed,
        "trusted_verifier_completed": trusted_completed,
        "receipt": receipt,
        "output": output,
        "cleanup": cleanup,
    }


def compose_project_name(run_id: str, attempt: int) -> str:
    """Derive the only Compose project name the controller may manage."""
    if not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise PolicyDenied("controller run ID is invalid for Compose ownership")
    if not isinstance(attempt, int) or not 1 <= attempt <= MAX_SEMANTIC_ATTEMPTS:
        raise PolicyDenied("controller attempt is invalid for Compose ownership")
    nonce = run_id.rsplit("-", 1)[1]
    return f"daiw{nonce}a{attempt}"


def compose_cleanup_intent(
    run_id: str,
    attempt: int,
    scenario_name: str,
    scenario: dict[str, Any],
) -> dict[str, Any]:
    """Bind recovery cleanup to controller-owned inputs before Compose starts."""
    if not isinstance(scenario_name, str) or not scenario_name:
        raise PolicyDenied("Compose cleanup intent scenario is invalid")
    project = compose_project_name(run_id, attempt)
    compose_file, _, _ = compose_context(
        scenario,
        scenario_repository(scenario),
        project,
    )
    return {
        "schema_version": COMPOSE_CLEANUP_INTENT_VERSION,
        "kind": "compose-cleanup-intent",
        "run_id": run_id,
        "attempt": attempt,
        "project": project,
        "scenario": scenario_name,
        "compose_file": str(compose_file.relative_to(PACKAGE_ROOT)),
        "compose_file_sha256": hashlib.sha256(compose_file.read_bytes()).hexdigest(),
    }


def validate_compose_cleanup_intent(
    value: Any,
    *,
    run_id: str,
    attempt: int,
    scenario_name: str,
    scenario: dict[str, Any],
) -> dict[str, Any]:
    """Validate an intent entirely against current controller-owned state."""
    expected = compose_cleanup_intent(run_id, attempt, scenario_name, scenario)
    if not isinstance(value, dict) or set(value) != set(expected):
        raise PolicyDenied("Compose cleanup intent fields are invalid")
    if value != expected:
        raise PolicyDenied("Compose cleanup intent does not match controller state")
    return expected


def validate_cleanup_run_identity(run_dir: Path, control: dict[str, Any]) -> str:
    run_id = control.get("run_id")
    if not isinstance(run_id, str) or RUN_ID_PATTERN.fullmatch(run_id) is None:
        raise PolicyDenied("cleanup requires a valid controller-issued run ID")
    if run_dir.name != run_id:
        raise PolicyDenied("cleanup run directory does not match its controller run ID")
    return run_id


def _compose_resource_inventory(project: str, compose_file: Path) -> dict[str, Any]:
    """List and validate resources before a destructive Compose operation."""
    expected_file = compose_file.resolve()
    expected_root = PACKAGE_ROOT.resolve()
    specifications = (
        (
            "containers",
            [
                "docker",
                "ps",
                "--all",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--format",
                (
                    '{{.ID}}|{{.Names}}|{{.Label "com.docker.compose.project"}}|'
                    '{{.Label "com.docker.compose.project.config_files"}}|'
                    '{{.Label "com.docker.compose.project.working_dir"}}'
                ),
            ],
            5,
        ),
        (
            "networks",
            [
                "docker",
                "network",
                "ls",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--format",
                '{{.ID}}|{{.Name}}|{{.Label "com.docker.compose.project"}}',
            ],
            3,
        ),
        (
            "volumes",
            [
                "docker",
                "volume",
                "ls",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--format",
                '{{.Name}}|{{.Label "com.docker.compose.project"}}',
            ],
            2,
        ),
    )
    inventory: dict[str, list[dict[str, str]]] = {
        "containers": [],
        "networks": [],
        "volumes": [],
    }
    failures: list[str] = []
    for kind, args, field_count in specifications:
        try:
            result = command(args, cwd=PACKAGE_ROOT, timeout=20)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failures.append(f"{kind} inventory failed: {type(exc).__name__}")
            continue
        if result.returncode != 0:
            failures.append(f"{kind} inventory command failed")
            continue
        for line in (item.strip() for item in result.stdout.splitlines() if item.strip()):
            fields = line.split("|")
            if len(fields) != field_count:
                failures.append(f"{kind} inventory was malformed")
                continue
            if kind == "containers":
                identifier, name, label, config_files, working_dir = fields
                try:
                    configured_paths = [
                        Path(item).resolve() for item in config_files.split(",") if item
                    ]
                    config_matches = configured_paths == [expected_file]
                    root_matches = Path(working_dir).resolve() == expected_root
                except (OSError, RuntimeError):
                    config_matches = False
                    root_matches = False
                if (
                    label != project
                    or not name.startswith((f"{project}-", f"{project}_"))
                    or not config_matches
                    or not root_matches
                ):
                    failures.append("container Compose ownership/config identity did not match")
                inventory[kind].append({"id": identifier[:12], "name": name})
            elif kind == "networks":
                identifier, name, label = fields
                if label != project or not name.startswith((f"{project}-", f"{project}_")):
                    failures.append("network Compose ownership did not match")
                inventory[kind].append({"id": identifier[:12], "name": name})
            else:
                name, label = fields
                if label != project or not name.startswith((f"{project}-", f"{project}_")):
                    failures.append("volume Compose ownership did not match")
                inventory[kind].append({"name": name})
    return {
        "verified": not failures,
        "failures": sorted(set(failures)),
        "resources": inventory,
        "resource_count": sum(len(items) for items in inventory.values()),
    }


def compose_context(
    scenario: dict[str, Any],
    workspace: Path,
    project: str,
) -> tuple[Path, str, dict[str, str]]:
    compose_file_value = scenario.get("compose_file")
    if not isinstance(compose_file_value, str) or not compose_file_value:
        raise PolicyDenied("scenario does not define a Compose verifier")
    compose_file = scoped_package_path(compose_file_value)
    if not compose_file.is_file():
        raise PolicyDenied("scenario Compose file does not exist")
    service = str(scenario.get("compose_service", "smoke"))
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", service) is None:
        raise PolicyDenied("scenario Compose service is invalid")
    environment_kind = scenario.get("compose_environment", "default")
    local_passwords = {
        "DAIW_POSTGRES_PASSWORD": hashlib.sha256(
            f"{project}:postgres:local-only".encode("utf-8")
        ).hexdigest(),
        "DAIW_EVIDENCE_READER_PASSWORD": hashlib.sha256(
            f"{project}:evidence-reader:local-only".encode("utf-8")
        ).hexdigest(),
        "DAIW_INCIDENT_APP_PASSWORD": hashlib.sha256(
            f"{project}:incident-app:local-only".encode("utf-8")
        ).hexdigest(),
    }
    if environment_kind == "incident":
        environment = {
            "DAIW_INCIDENT_CANDIDATE": str(workspace),
            "DAIW_INCIDENT_PROJECT_NAME": project,
            **local_passwords,
        }
    elif environment_kind == "default":
        environment = {
            "DAIW_WORKSPACE": str(workspace),
            "DAIW_POSTGRES_PASSWORD": local_passwords["DAIW_POSTGRES_PASSWORD"],
        }
    else:
        raise PolicyDenied("scenario Compose environment is unsupported")
    return compose_file, service, environment


def _dockerfile_base_images(path: Path) -> list[str]:
    """Return external base images while rejecting unresolved or unpinned stages."""
    resolved = path.resolve()
    package_root = PACKAGE_ROOT.resolve()
    if (
        (resolved != package_root and package_root not in resolved.parents)
        or path.is_symlink()
        or not path.is_file()
        or path.stat().st_size > 256 * 1024
    ):
        raise PolicyDenied("service-stack Dockerfile is outside the package or irregular")
    images: list[str] = []
    aliases: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.match(
            r"^\s*FROM(?:\s+--platform=\S+)?\s+(\S+)(?:\s+AS\s+(\S+))?\s*$",
            line,
            re.IGNORECASE,
        )
        if match is None:
            continue
        image, alias = match.groups()
        if image not in aliases:
            if re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image) is None:
                raise PolicyDenied("service-stack Dockerfile base image is not digest-pinned")
            images.append(image)
        if alias:
            aliases.add(alias)
    if not images:
        raise PolicyDenied("service-stack Dockerfile has no external base image")
    return images


def service_stack_environment_problems(
    scenario: dict[str, Any],
    workspace: Path,
    project: str,
) -> list[str]:
    """Validate one selected Compose graph and require every pinned image locally."""
    compose_file, compose_service, compose_environment = compose_context(
        scenario,
        workspace,
        project,
    )
    config = command(
        [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "-p",
            project,
            "config",
            "--format",
            "json",
        ],
        cwd=PACKAGE_ROOT,
        timeout=30,
        extra_env=compose_environment,
    )
    if config.returncode != 0:
        return ["Compose configuration is invalid: " + redact_text(config.stdout)[-1000:]]
    try:
        resolved_config = json.loads(config.stdout)
    except json.JSONDecodeError:
        return ["Compose configuration did not return valid JSON"]
    services = resolved_config.get("services") if isinstance(resolved_config, dict) else None
    if not isinstance(services, dict) or not services:
        return ["Compose configuration has no services"]
    if compose_service not in services:
        return [f"declared Compose verification service is missing: {compose_service}"]

    images: set[str] = set()
    try:
        for service_name, service in services.items():
            if not isinstance(service_name, str) or not isinstance(service, dict):
                raise PolicyDenied("Compose service contract is invalid")
            image = service.get("image")
            build = service.get("build")
            if image is not None:
                if (
                    not isinstance(image, str)
                    or re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image) is None
                ):
                    raise PolicyDenied(f"Compose service {service_name} image is not digest-pinned")
                images.add(image)
            if build is not None:
                if isinstance(build, str):
                    context = Path(build)
                    dockerfile_name = "Dockerfile"
                elif isinstance(build, dict):
                    context_value = build.get("context")
                    dockerfile_value = build.get("dockerfile", "Dockerfile")
                    if not isinstance(context_value, str) or not isinstance(dockerfile_value, str):
                        raise PolicyDenied(
                            f"Compose service {service_name} build contract is invalid"
                        )
                    context = Path(context_value)
                    dockerfile_name = dockerfile_value
                else:
                    raise PolicyDenied(f"Compose service {service_name} build contract is invalid")
                if not context.is_absolute():
                    context = (compose_file.parent / context).resolve()
                context = context.resolve()
                package_root = PACKAGE_ROOT.resolve()
                if (
                    (context != package_root and package_root not in context.parents)
                    or context.is_symlink()
                    or not context.is_dir()
                ):
                    raise PolicyDenied(
                        f"Compose service {service_name} build context is outside the package"
                    )
                dockerfile = (context / dockerfile_name).resolve()
                if dockerfile != context and context not in dockerfile.parents:
                    raise PolicyDenied(
                        f"Compose service {service_name} Dockerfile escapes its context"
                    )
                images.update(_dockerfile_base_images(dockerfile))
            if image is None and build is None:
                raise PolicyDenied(f"Compose service {service_name} has no image or build contract")
    except (OSError, UnicodeError, PolicyDenied) as exc:
        return [str(exc)]

    problems: list[str] = []
    for image in sorted(images):
        inspected = command(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            cwd=PACKAGE_ROOT,
            timeout=20,
        )
        if inspected.returncode != 0:
            problems.append(
                f"pinned service-stack image is unavailable: {image}; "
                "run ./scripts/bootstrap-pinned-images.sh all"
            )
    return problems


def validate_docker_scenario_contract(scenario: dict[str, Any]) -> None:
    """Fail before artifacts or model calls when an opt-in stack is not usable."""
    if not shutil.which("docker"):
        raise PolicyDenied("--with-docker requires an available Docker command")
    problems = service_stack_environment_problems(
        scenario,
        scenario_repository(scenario),
        "daiw-contract-preflight",
    )
    if problems:
        raise PolicyDenied("; ".join(problems))


def compose_test(
    workspace: Path,
    project: str,
    deadline: float,
    scenario: dict[str, Any] | None = None,
) -> dict[str, Any]:
    selected = scenario or {}
    compose_file, service, compose_environment = compose_context(
        selected,
        workspace,
        project,
    )
    result = command(
        [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "-p",
            project,
            "up",
            "--build",
            "--pull",
            "never",
            "--abort-on-container-exit",
            "--exit-code-from",
            service,
            "--attach",
            service,
        ],
        cwd=PACKAGE_ROOT,
        timeout=min(600, remaining_seconds(deadline)),
        extra_env=compose_environment,
    )
    return {
        "command": (
            "docker compose up --build --pull never --abort-on-container-exit "
            f"--exit-code-from {service} --attach {service}"
        ),
        "exit_code": result.returncode,
        "passed": result.returncode == 0,
        "output": redact_text(result.stdout)[-12000:],
        "compose_project": project,
        "compose_file": compose_file.name,
        "compose_service": service,
        "authority": "veto-only",
    }


def compose_cleanup(
    run_id: str,
    attempt: int,
    workspace: Path | None = None,
    scenario: dict[str, Any] | None = None,
) -> dict[str, Any]:
    project = compose_project_name(run_id, attempt)
    selected = scenario or {}
    compose_file, _, compose_environment = compose_context(
        selected,
        workspace or FIXTURES / "repository",
        project,
    )
    before = _compose_resource_inventory(project, compose_file)
    if not before["verified"]:
        return {
            "project": project,
            "compose_file": compose_file.name,
            "exit_code": 1,
            "complete": False,
            "ownership_verified": False,
            "resources_before": before,
            "output": "Compose ownership verification failed; cleanup was not attempted",
        }
    if before["resource_count"] == 0:
        return {
            "project": project,
            "compose_file": compose_file.name,
            "exit_code": 0,
            "complete": True,
            "ownership_verified": True,
            "removed": False,
            "resources_before": before,
            "resources_after": before,
            "output": "No owned Compose resources were present",
        }
    result = command(
        [
            "docker",
            "compose",
            "-f",
            str(compose_file),
            "-p",
            project,
            "down",
            "--volumes",
            "--remove-orphans",
            "--timeout",
            "10",
        ],
        cwd=PACKAGE_ROOT,
        timeout=60,
        extra_env=compose_environment,
    )
    after = _compose_resource_inventory(project, compose_file)
    complete = result.returncode == 0 and after["verified"] and after["resource_count"] == 0
    return {
        "project": project,
        "compose_file": compose_file.name,
        "exit_code": 0 if complete else (result.returncode or 1),
        "complete": complete,
        "ownership_verified": True,
        "removed": complete,
        "resources_before": before,
        "resources_after": after,
        "output": redact_text(result.stdout)[-2000:],
    }


def scenario_test(
    run_dir: Path,
    workspace: Path,
    scenario: dict[str, Any],
    project: str,
    deadline: float,
    *,
    with_docker: bool,
    run_id: str,
    attempt: int,
    patch_sha256: str,
) -> dict[str, Any]:
    fixture_digest = tree_digest(scenario_repository(scenario))
    checks: list[dict[str, Any]] = [
        unit_test(
            workspace,
            deadline,
            run_dir=run_dir,
            run_id=run_id,
            attempt=attempt,
            phase="attempt",
        )
    ]
    checks.append(
        controller_test(
            workspace,
            scenario_controller_verifier(scenario),
            deadline,
            run_dir=run_dir,
            run_id=run_id,
            attempt=attempt,
            phase="attempt",
            fixture_digest=fixture_digest,
            patch_sha256=patch_sha256,
        )
    )
    if with_docker and all(check["passed"] for check in checks):
        checks.append(compose_test(workspace, project, deadline, scenario))
    passed = all(check["passed"] for check in checks)
    return {
        "command": " && ".join(check["command"] for check in checks),
        "exit_code": 0
        if passed
        else next(check["exit_code"] for check in checks if not check["passed"]),
        "passed": passed,
        "output": "\n\n".join(check["output"] for check in checks)[-20000:],
        "checks": checks,
        **(
            {"compose_project": project}
            if any("compose_project" in check for check in checks)
            else {}
        ),
    }


def independent_verify(
    run_dir: Path,
    patch_path: Path,
    expected_digest: str,
    deadline: float,
    *,
    run_id: str,
    attempt: int,
    repository: Path | None = None,
    verifier: Path | None = None,
) -> dict[str, Any]:
    source_repository = (repository or FIXTURES / "repository").resolve(strict=True)
    fixture_digest = tree_digest(source_repository)
    patch_sha256 = hashlib.sha256(patch_path.read_bytes()).hexdigest()
    workspace = create_workspace(
        run_dir,
        "independent-verifier",
        source_repository,
    )
    try:
        candidate = apply_candidate(workspace, patch_path, deadline)
        checks: list[dict[str, Any]] = [
            unit_test(
                workspace,
                deadline,
                run_dir=run_dir,
                run_id=run_id,
                attempt=attempt,
                phase="independent",
            )
        ]
        checks.append(
            controller_test(
                workspace,
                verifier,
                deadline,
                run_dir=run_dir,
                run_id=run_id,
                attempt=attempt,
                phase="independent",
                fixture_digest=fixture_digest,
                patch_sha256=patch_sha256,
            )
        )
        passed = all(check["passed"] for check in checks)
        test_result = {
            "command": " && ".join(check["command"] for check in checks),
            "exit_code": 0
            if passed
            else next(check["exit_code"] for check in checks if not check["passed"]),
            "passed": passed,
            "output": "\n\n".join(check["output"] for check in checks)[-16000:],
            "checks": checks,
        }
        accepted = passed and candidate["candidate_digest"] == expected_digest
        return {
            "accepted": accepted,
            "candidate_digest": candidate["candidate_digest"],
            "tested_digest": expected_digest,
            "test": test_result,
        }
    finally:
        shutil.rmtree(workspace.parent, ignore_errors=True)
        if workspace.parent.exists():
            raise FlowError("independent verifier workspace cleanup did not complete")


def candidate_patch_artifact_issues(
    run_dir: Path,
    candidate: dict[str, Any],
    attempt: int,
) -> list[str]:
    issues: list[str] = []
    suffix = "deepagents" if candidate.get("source") == "deepagents-real-model" else "fixture"
    expected_name = f"attempt-{attempt}-{suffix}.patch"
    if candidate.get("patch") != expected_name:
        return ["candidate patch artifact name is invalid"]
    patch_path = run_dir / expected_name
    if not patch_path.is_file() or patch_path.is_symlink():
        return ["candidate patch artifact is missing or irregular"]
    try:
        payload = patch_path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        _text, paths = validate_deepagents_patch_bytes(payload)
    except (OSError, PolicyDenied):
        return ["candidate patch artifact is invalid"]
    if candidate.get("patch_sha256") != digest:
        issues.append("candidate patch artifact digest does not match")
    if candidate.get("changed_paths") != paths:
        issues.append("candidate patch artifact paths do not match")
    return issues


def recompute_retained_candidate_digest(
    repository: Path,
    patch_path: Path,
) -> str:
    """Apply a retained patch to a fresh trusted baseline and hash the result."""
    with tempfile.TemporaryDirectory(prefix="daiw-retained-digest-") as temporary:
        workspace = create_workspace(Path(temporary), "candidate", repository)
        applied = apply_candidate(workspace, patch_path, time.monotonic() + 30)
        return str(applied["candidate_digest"])


def cleanup_evidence_issues(
    run_dir: Path,
    value: Any,
    *,
    label: str,
    closeout_record: bool = False,
) -> list[str]:
    """Validate the complete cleanup postcondition, not its summary flag alone."""
    issues: list[str] = []
    expected_fields = {
        "cleanup_complete",
        "workspace_cleanup",
        "compose_cleanup",
        "candidate_container_cleanup",
        "deepagents_cleanup_complete",
    }
    if closeout_record:
        expected_fields |= {"at", "retained"}
        if isinstance(value, dict) and "draft_delivery_absent" in value:
            expected_fields.add("draft_delivery_absent")
    if not isinstance(value, dict) or set(value) != expected_fields:
        return [f"{label} cleanup evidence fields are invalid"]
    if closeout_record and "draft_delivery_absent" in value:
        if value.get("draft_delivery_absent") is not True:
            issues.append(f"{label} draft-delivery cleanup state is invalid")
    workspace = value.get("workspace_cleanup")
    if (
        not isinstance(workspace, dict)
        or set(workspace) != {"complete", "removed", "failures"}
        or workspace.get("complete") is not True
        or workspace.get("failures") != []
        or not isinstance(workspace.get("removed"), list)
        or any(not isinstance(item, str) for item in workspace.get("removed", []))
        or workspace.get("removed") != sorted(set(workspace.get("removed", [])))
    ):
        issues.append(f"{label} workspace cleanup is invalid")

    candidate_cleanup = value.get("candidate_container_cleanup")
    candidate_results = (
        candidate_cleanup.get("results") if isinstance(candidate_cleanup, dict) else None
    )
    if (
        not isinstance(candidate_cleanup, dict)
        or set(candidate_cleanup) != {"complete", "results"}
        or candidate_cleanup.get("complete") is not True
        or not isinstance(candidate_results, list)
    ):
        issues.append(f"{label} candidate-container cleanup is invalid")
        candidate_results = []
    observed_phases: list[str] = []
    for result in candidate_results:
        if (
            not isinstance(result, dict)
            or set(result) != {"phase", "complete", "removed", "container_id"}
            or result.get("phase") not in CANDIDATE_CONTAINER_PHASES
            or result.get("complete") is not True
            or type(result.get("removed")) is not bool
            or (
                result.get("container_id") is not None
                and (
                    not isinstance(result.get("container_id"), str)
                    or re.fullmatch(r"[0-9a-f]{12}", result["container_id"]) is None
                )
            )
        ):
            issues.append(f"{label} candidate-container cleanup result is invalid")
            continue
        observed_phases.append(result["phase"])
    expected_phases: list[str] = []
    for intent_path in run_dir.glob("attempt-*-candidate-container-intent.json"):
        match = re.fullmatch(
            r"attempt-[1-5]-(attempt-unit|attempt-verifier|independent-unit|"
            r"independent-verifier)-candidate-container-intent\.json",
            intent_path.name,
        )
        if match is not None:
            expected_phases.append(match.group(1))
    if sorted(observed_phases) != sorted(expected_phases):
        issues.append(f"{label} candidate-container cleanup coverage is incomplete")

    compose_cleanup = value.get("compose_cleanup")
    if not isinstance(compose_cleanup, list):
        issues.append(f"{label} Compose cleanup is invalid")
        compose_cleanup = []

    def valid_compose_inventory(inventory: Any, *, require_empty: bool) -> bool:
        if (
            not isinstance(inventory, dict)
            or set(inventory) != {"verified", "failures", "resources", "resource_count"}
            or inventory.get("verified") is not True
            or inventory.get("failures") != []
            or type(inventory.get("resource_count")) is not int
            or inventory["resource_count"] < 0
        ):
            return False
        resources = inventory.get("resources")
        if not isinstance(resources, dict) or set(resources) != {
            "containers",
            "networks",
            "volumes",
        }:
            return False
        if any(not isinstance(items, list) for items in resources.values()):
            return False
        observed_count = sum(len(items) for items in resources.values())
        return observed_count == inventory["resource_count"] and (
            not require_empty or observed_count == 0
        )

    for result in compose_cleanup:
        before = result.get("resources_before") if isinstance(result, dict) else None
        after = result.get("resources_after") if isinstance(result, dict) else None
        removed = result.get("removed") if isinstance(result, dict) else None
        if (
            not isinstance(result, dict)
            or set(result)
            != {
                "project",
                "compose_file",
                "exit_code",
                "complete",
                "ownership_verified",
                "removed",
                "resources_before",
                "resources_after",
                "output",
            }
            or result.get("exit_code") != 0
            or result.get("complete") is not True
            or result.get("ownership_verified") is not True
            or type(removed) is not bool
            or not valid_compose_inventory(before, require_empty=False)
            or not valid_compose_inventory(after, require_empty=True)
            or removed is not (before.get("resource_count") > 0)
        ):
            issues.append(f"{label} Compose cleanup result is invalid")
    if len(compose_cleanup) != len(list(run_dir.glob("attempt-*-compose-intent.json"))):
        issues.append(f"{label} Compose cleanup coverage is incomplete")
    if value.get("deepagents_cleanup_complete") is not True:
        issues.append(f"{label} Deep Agents cleanup is incomplete")
    if value.get("cleanup_complete") is not True or issues:
        issues.append(f"{label} aggregate cleanup postcondition is incomplete")
    return issues


def delivery_eligibility_issues(
    run_dir: Path,
    control: dict[str, Any],
    candidate: dict[str, Any],
    test_result: dict[str, Any],
    verification: dict[str, Any],
    scenario: dict[str, Any],
) -> tuple[list[str], list[dict[str, Any]]]:
    issues: list[str] = []
    issues.extend(verify_retained_attempt_chain(run_dir, control))
    try:
        validate_candidate_readiness(
            candidate_readiness(candidate, test_result),
            candidate,
            require_ready=True,
        )
    except PolicyDenied:
        issues.append("delivery candidate readiness contract is invalid")
    attempt = control.get("attempts")
    if isinstance(attempt, int):
        issues.extend(retry_contract_artifact_issues(run_dir, scenario, attempt))
        issues.extend(candidate_patch_artifact_issues(run_dir, candidate, attempt))
        retained_digests: list[str] = []
        for path in sorted(run_dir.glob("attempt-*-candidate.json")):
            try:
                retained = read_json(path)
            except (OSError, UnicodeError, json.JSONDecodeError):
                issues.append("delivery retry candidate chain is malformed")
                continue
            digest = retained.get("candidate_digest") if isinstance(retained, dict) else None
            if not _is_sha256(digest):
                issues.append("delivery retry candidate digest is invalid")
            else:
                retained_digests.append(digest)
        if len(retained_digests) != len(set(retained_digests)):
            issues.append("delivery retry candidate digests are not distinct")
    else:
        issues.append("delivery candidate attempt is invalid")
    verifier = scenario_controller_verifier(scenario)
    if verifier is None:
        return ["delivery has no trusted verifier"], []
    fixture_digest = tree_digest(scenario_repository(scenario))
    verifier_sha256 = verifier_bundle_digest(verifier)
    common = {
        "run_id": str(control.get("run_id", "")),
        "attempt": int(control.get("attempts", 0)),
        "candidate_digest": str(candidate.get("candidate_digest", "")),
        "patch_sha256": str(candidate.get("patch_sha256", "")),
        "fixture_digest": fixture_digest,
        "verifier_sha256": verifier_sha256,
    }
    attempt_receipt = _trusted_verifier_receipt(
        test_result,
        phase="attempt",
        **common,
    )
    independent_receipt = _trusted_verifier_receipt(
        verification.get("test"),
        phase="independent",
        **common,
    )
    if attempt_receipt is None:
        issues.append("delivery lacks a valid attempt verifier receipt")
    if independent_receipt is None:
        issues.append("delivery lacks a valid independent verifier receipt")
    if (
        attempt_receipt is not None
        and independent_receipt is not None
        and attempt_receipt["nonce"] == independent_receipt["nonce"]
    ):
        issues.append("delivery verifier receipt nonce was replayed")
    expected_digest = candidate.get("candidate_digest")
    if (
        verification.get("accepted") is not True
        or verification.get("candidate_digest") != expected_digest
        or verification.get("tested_digest") != expected_digest
    ):
        issues.append("delivery candidate was not independently verified")
    if control.get("pre_delivery_cleanup_complete") is not True:
        issues.append("delivery cleanup prerequisite is incomplete")
    try:
        pre_delivery_cleanup = read_json(run_dir / "pre-delivery-cleanup.json")
    except (OSError, UnicodeError, json.JSONDecodeError):
        issues.append("delivery cleanup evidence is missing")
    else:
        issues.extend(
            cleanup_evidence_issues(
                run_dir,
                pre_delivery_cleanup,
                label="pre-delivery",
            )
        )
    receipts = [
        receipt for receipt in (attempt_receipt, independent_receipt) if receipt is not None
    ]
    return sorted(set(issues)), receipts


def mock_publish(
    run_dir: Path,
    control: dict[str, Any],
    candidate: dict[str, Any],
    test_result: dict[str, Any],
    verification: dict[str, Any],
    scenario: dict[str, Any],
) -> None:
    issues, receipts = delivery_eligibility_issues(
        run_dir,
        control,
        candidate,
        test_result,
        verification,
        scenario,
    )
    if issues:
        raise PolicyDenied("draft delivery is ineligible: " + "; ".join(issues))
    finalize_artifact_manifest(run_dir)
    manifest_issues = verify_artifact_manifest(run_dir)
    if manifest_issues:
        raise PolicyDenied(
            "draft delivery artifact manifest is ineligible: " + "; ".join(manifest_issues)
        )
    payload = {
        "kind": "mock_github_delivery",
        "repository": control["repository"],
        "base": control["base_revision"],
        "head": f"deepagents/{control['issue_id'].lower()}-{control['run_id'][-8:]}",
        "draft": True,
        "candidate_digest": candidate["candidate_digest"],
        "verifier_receipt_sha256": [
            hashlib.sha256(
                json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            for receipt in receipts
        ],
        "operations": ["create_branch", "create_commit", "create_pull_request"],
        "forbidden_operations_exposed": [],
    }
    write_json(run_dir / "mock-github.json", payload)


def mock_notify(run_dir: Path, control: dict[str, Any]) -> None:
    target = run_dir / "mock-slack.json"
    payload = {
        "kind": "mock_slack_delivery",
        "run_id": control["run_id"],
        "issue_id": control.get("issue_id"),
        "outcome": control["outcome"],
        "attempts": control["attempts"],
        "message": (
            "Local Deep Agents incident workflow ended with "
            f"{control['outcome']} after {control['attempts']} attempt(s)."
        ),
    }
    write_json(target, redact(payload))


def _allowed_retained_artifact(relative: str) -> bool:
    fixed = {
        "control.json",
        "events.jsonl",
        "evidence.json",
        "verification.json",
        "pre-delivery-cleanup.json",
        "mock-github.json",
        "mock-slack.json",
        "closeout.json",
    }
    patterns = (
        r"attempt-[1-5]-(?:candidate|result|request)\.json",
        r"attempt-[1-5]-feedback\.json",
        r"attempt-[1-5]-verification\.json",
        r"attempt-[1-5]-(?:fixture|deepagents)\.patch",
        r"attempt-[1-5]-deepagents-(?:request|execution)\.json",
        r"attempt-[1-5]-compose-intent\.json",
        r"attempt-[1-5]-(?:attempt-unit|attempt-verifier|independent-unit|independent-verifier)-candidate-container-intent\.json",
        r"attempt-[1-5]-(?:attempt-unit|attempt-verifier|independent-unit|independent-verifier)-candidate-container\.cid",
    )
    return relative in fixed or any(re.fullmatch(pattern, relative) for pattern in patterns)


def sanitize_retained_artifacts(run_dir: Path) -> list[str]:
    """Assert host paths were redacted before retention and hashing."""
    roots = {
        str(PACKAGE_ROOT.absolute()),
        str(PACKAGE_ROOT.resolve()),
        str(Path.home().absolute()),
        str(Path.home().resolve()),
        str(run_dir.absolute()),
        str(run_dir.resolve()),
        str(run_dir.parent.absolute()),
        str(run_dir.parent.resolve()),
    }
    forbidden = [root for root in sorted(roots, key=len, reverse=True) if root != "/"]
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == ARTIFACT_MANIFEST_NAME:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeError as exc:
            raise PolicyDenied("retained non-patch artifact is not UTF-8") from exc
        if any(root in text for root in forbidden):
            raise PolicyDenied(
                f"local absolute path reached retained artifact: {path.relative_to(run_dir)}"
            )
    return []


def retained_internal_digests(run_dir: Path) -> dict[str, Any]:
    """Compute cross-artifact digest links recorded by the unsigned manifest."""
    control = read_json(run_dir / "control.json")
    candidates: dict[str, Any] = {}
    for path in sorted(run_dir.glob("attempt-*-candidate.json")):
        candidate = read_json(path)
        candidates[path.name] = {
            "candidate_digest": candidate.get("candidate_digest"),
            "patch_sha256": candidate.get("patch_sha256"),
        }
    verification_path = run_dir / "verification.json"
    verification_digest = None
    if verification_path.is_file():
        verification_digest = read_json(verification_path).get("candidate_digest")
    return {
        "workflow_policy_sha256": WORKFLOW_POLICY_SHA256,
        "control_candidate_digest": control.get("candidate_digest"),
        "verification_candidate_digest": verification_digest,
        "candidate_records": candidates,
    }


def finalize_artifact_manifest(run_dir: Path) -> dict[str, Any]:
    """Sanitize then hash the exact allowlisted retained artifact set."""
    sanitized = sanitize_retained_artifacts(run_dir)
    files: dict[str, dict[str, Any]] = {}
    for path in sorted(run_dir.rglob("*")):
        if not path.is_file() or path.name == ARTIFACT_MANIFEST_NAME:
            continue
        relative = path.relative_to(run_dir).as_posix()
        if not _allowed_retained_artifact(relative):
            # Keep the manifest itself allowlisted. Verification will report the
            # extra retained path without making closeout mask the run outcome.
            continue
        payload = path.read_bytes()
        files[relative] = {
            "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload),
        }
    manifest = {
        "schema_version": ARTIFACT_MANIFEST_VERSION,
        "algorithm": "sha256",
        "sanitized_before_hashing": True,
        "sanitized_artifacts": sanitized,
        "signing": {"status": "deferred"},
        "files": files,
        "internal_digests": retained_internal_digests(run_dir),
    }
    write_json(run_dir / ARTIFACT_MANIFEST_NAME, manifest)
    return manifest


def retained_artifact_inventory_issues(run_dir: Path, paths: set[str]) -> list[str]:
    """Bind attempt-numbered artifacts and route-specific evidence to control state."""
    issues: list[str] = []
    try:
        control = read_json(run_dir / "control.json")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        return ["retained artifact inventory lacks valid control state"]
    attempts = control.get("attempts")
    if type(attempts) is not int or not 0 <= attempts <= MAX_SEMANTIC_ATTEMPTS:
        return ["retained artifact inventory has invalid attempt state"]
    for relative in sorted(paths):
        match = re.fullmatch(r"attempt-(\d+)-.+", relative)
        if match is not None and int(match.group(1)) > attempts:
            issues.append(f"retained artifact attempt exceeds control state: {relative}")

    complete_chain = (
        control.get("outcome") == "SUCCEEDED"
        or control.get("failure_reason") == "semantic attempts exhausted or no candidate remained"
    )
    for attempt in range(1, attempts + 1):
        stem = f"attempt-{attempt}"
        candidate_path = run_dir / f"{stem}-candidate.json"
        if complete_chain:
            for required in (
                f"{stem}-request.json",
                f"{stem}-candidate.json",
                f"{stem}-result.json",
            ):
                if required not in paths:
                    issues.append(f"retained artifact inventory is missing {required}")
        if not candidate_path.is_file():
            continue
        try:
            candidate = read_json(candidate_path)
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
            continue
        source = candidate.get("source") if isinstance(candidate, dict) else None
        if source not in CANDIDATE_SOURCES:
            issues.append(f"retained artifact inventory has invalid source at attempt {attempt}")
            continue
        expected_patch = (
            f"{stem}-deepagents.patch"
            if source == "deepagents-real-model"
            else f"{stem}-fixture.patch"
        )
        other_patch = (
            f"{stem}-fixture.patch"
            if source == "deepagents-real-model"
            else f"{stem}-deepagents.patch"
        )
        if expected_patch not in paths:
            issues.append(f"retained artifact inventory is missing {expected_patch}")
        if other_patch in paths:
            issues.append(f"retained artifact inventory has route-conflicting {other_patch}")
        deep_files = {
            f"{stem}-deepagents-request.json",
            f"{stem}-deepagents-execution.json",
        }
        if source == "deepagents-real-model":
            for required in sorted(deep_files):
                if required not in paths:
                    issues.append(f"retained artifact inventory is missing {required}")
        else:
            for forbidden in sorted(deep_files & paths):
                issues.append(f"retained artifact inventory has fixture-incompatible {forbidden}")
    return issues


def verify_artifact_manifest(run_dir: Path) -> list[str]:
    issues: list[str] = []
    path = run_dir / ARTIFACT_MANIFEST_NAME
    if not path.is_file() or path.is_symlink():
        return ["missing or irregular final artifact manifest"]
    try:
        manifest = read_json(path)
    except (OSError, UnicodeError, json.JSONDecodeError):
        return ["final artifact manifest is malformed"]
    expected_fields = {
        "schema_version",
        "algorithm",
        "sanitized_before_hashing",
        "sanitized_artifacts",
        "signing",
        "files",
        "internal_digests",
    }
    if not isinstance(manifest, dict) or set(manifest) != expected_fields:
        return ["final artifact manifest fields are invalid"]
    if (
        manifest.get("schema_version") != ARTIFACT_MANIFEST_VERSION
        or manifest.get("algorithm") != "sha256"
        or manifest.get("sanitized_before_hashing") is not True
        or manifest.get("signing") != {"status": "deferred"}
    ):
        issues.append("final artifact manifest metadata is invalid")
    sanitized = manifest.get("sanitized_artifacts")
    if (
        not isinstance(sanitized, list)
        or any(not isinstance(item, str) for item in sanitized)
        or sanitized != sorted(set(sanitized))
        or sanitized
    ):
        issues.append("final artifact manifest sanitized artifacts are invalid")
    files = manifest.get("files")
    if not isinstance(files, dict):
        return sorted(set(issues + ["final artifact manifest file map is invalid"]))
    actual_paths = {
        item.relative_to(run_dir).as_posix()
        for item in run_dir.rglob("*")
        if item.is_file() and item.name != ARTIFACT_MANIFEST_NAME
    }
    manifest_paths = set(files)
    if actual_paths != manifest_paths:
        issues.append("final artifact manifest has missing or extra files")
    issues.extend(retained_artifact_inventory_issues(run_dir, actual_paths))
    for relative in sorted(actual_paths | manifest_paths):
        if not _allowed_retained_artifact(relative):
            issues.append(f"retained artifact is outside the allowlist: {relative}")
        item = run_dir / relative
        record = files.get(relative)
        if not item.is_file() or not isinstance(record, dict) or set(record) != {"sha256", "bytes"}:
            issues.append(f"final artifact manifest entry is invalid: {relative}")
            continue
        payload = item.read_bytes()
        if (
            record.get("bytes") != len(payload)
            or record.get("sha256") != hashlib.sha256(payload).hexdigest()
        ):
            issues.append(f"retained artifact digest mismatch: {relative}")
    try:
        if manifest.get("internal_digests") != retained_internal_digests(run_dir):
            issues.append("final artifact manifest internal digests do not match")
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
        issues.append("final artifact manifest internal digests are unverifiable")
    forbidden_roots = {
        str(PACKAGE_ROOT.absolute()),
        str(PACKAGE_ROOT.resolve()),
        str(Path.home().absolute()),
        str(Path.home().resolve()),
        str(run_dir.absolute()),
        str(run_dir.resolve()),
        str(run_dir.parent.absolute()),
        str(run_dir.parent.resolve()),
    }
    for artifact in sorted(run_dir.rglob("*")):
        if not artifact.is_file():
            continue
        text = artifact.read_text(encoding="utf-8", errors="replace")
        if any(root != "/" and root in text for root in forbidden_roots):
            issues.append(
                f"local absolute path retained in {artifact.relative_to(run_dir).as_posix()}"
            )
    return sorted(set(issues))


def remove_workspaces(run_dir: Path) -> dict[str, Any]:
    removed: list[str] = []
    failures: list[str] = []
    for workspace in sorted(run_dir.glob("attempt-*/workspace")):
        parent = workspace.parent.resolve()
        if run_dir.resolve() not in parent.parents:
            failures.append("refused cleanup outside the run directory")
            continue
        try:
            shutil.rmtree(parent)
        except OSError as exc:
            failures.append(f"{parent.name}: {type(exc).__name__}")
        if parent.exists():
            failures.append(f"{parent.name}: still present")
        else:
            removed.append(parent.name)
    verifier = run_dir / "independent-verifier"
    if verifier.exists():
        try:
            shutil.rmtree(verifier)
        except OSError as exc:
            failures.append(f"{verifier.name}: {type(exc).__name__}")
        if verifier.exists():
            failures.append(f"{verifier.name}: still present")
        else:
            removed.append(verifier.name)
    return {
        "complete": not failures,
        "removed": sorted(set(removed)),
        "failures": sorted(set(failures)),
    }


def cleanup_resources(
    run_dir: Path,
    compose_records: list[dict[str, Any]],
) -> dict[str, Any]:
    try:
        control = read_json(run_dir / "control.json")
        run_id = validate_cleanup_run_identity(run_dir, control)
        attempts = control.get("attempts")
        if not isinstance(attempts, int) or not 0 <= attempts <= MAX_SEMANTIC_ATTEMPTS:
            raise PolicyDenied("candidate container cleanup attempt state is invalid")
    except (OSError, json.JSONDecodeError, PolicyDenied, TypeError) as exc:
        return {
            "cleanup_complete": False,
            "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
            "compose_cleanup": [],
            "candidate_container_cleanup": {
                "complete": False,
                "results": [],
                "reason": f"cleanup identity validation failed: {type(exc).__name__}",
            },
            "deepagents_cleanup_complete": False,
        }
    candidate_container_cleanup = cleanup_candidate_test_containers(
        run_dir,
        run_id,
        attempts,
    )
    compose_cleanup_results: list[dict[str, Any]] = []
    scenarios = read_json(FIXTURES / "scenarios.json")
    for record in compose_records:
        if not shutil.which("docker"):
            compose_cleanup_results.append(
                {
                    "project": record.get("project"),
                    "exit_code": 1,
                    "output": "Docker is unavailable for required cleanup",
                }
            )
            continue
        scenario = scenarios.get(record.get("scenario"), {})
        try:
            cleanup = compose_cleanup(
                record["run_id"],
                record["attempt"],
                scenario_repository(scenario),
                scenario,
            )
        except Exception as exc:
            cleanup = {
                "project": record.get("project"),
                "exit_code": 1,
                "output": f"cleanup failed: {type(exc).__name__}",
            }
        record["cleanup"] = cleanup
        compose_cleanup_results.append(cleanup)
    workspace_cleanup = remove_workspaces(run_dir)
    deepagents_cleanup_ok = True
    try:
        deepagents_execution_records = [
            read_json(path) for path in sorted(run_dir.glob("attempt-*-deepagents-execution.json"))
        ]
        deepagents_cleanup_ok = all(
            record.get("cleanup", {}).get("complete") is True
            for record in deepagents_execution_records
        )
    except (OSError, json.JSONDecodeError, TypeError):
        deepagents_cleanup_ok = False
    cleanup_ok = (
        all(
            item.get("exit_code") == 0
            and item.get("complete") is True
            and item.get("ownership_verified") is True
            for item in compose_cleanup_results
        )
        and workspace_cleanup["complete"]
        and candidate_container_cleanup["complete"]
        and deepagents_cleanup_ok
    )
    return {
        "cleanup_complete": cleanup_ok,
        "workspace_cleanup": workspace_cleanup,
        "compose_cleanup": compose_cleanup_results,
        "candidate_container_cleanup": candidate_container_cleanup,
        "deepagents_cleanup_complete": deepagents_cleanup_ok,
    }


def closeout(
    run_dir: Path, control: dict[str, Any], compose_records: list[dict[str, Any]]
) -> dict[str, Any]:
    cleanup = cleanup_resources(run_dir, compose_records)
    cleanup_ok = cleanup["cleanup_complete"]
    closeout_record = {
        "at": utc_now(),
        "cleanup_complete": cleanup_ok,
        **cleanup,
        "retained": [
            "control.json",
            "events.jsonl",
            "evidence.json when collected",
            "attempt result packets",
            "Deep Agents request, execution, and exact patch evidence when used",
            "verification.json on success",
            "mock delivery payloads",
        ],
    }
    if not cleanup_ok or control.get("outcome") != "SUCCEEDED":
        delivery = run_dir / "mock-github.json"
        try:
            delivery.unlink(missing_ok=True)
        except OSError:
            pass
        closeout_record["draft_delivery_absent"] = not delivery.exists()
    write_json(run_dir / "closeout.json", closeout_record)
    control["cleanup_complete"] = cleanup_ok
    if not cleanup_ok:
        control["outcome"] = "CLEANUP_FAILED"
        control["failure_reason"] = "cleanup postconditions did not complete"
    control["state"] = "CLOSED" if cleanup_ok else "CLEANUP_FAILED"
    write_json(run_dir / "control.json", control)
    append_event(run_dir, control["state"], cleanup_complete=cleanup_ok)
    return closeout_record


def run_flow(
    scenario_name: str,
    *,
    with_docker: bool = False,
    independent_diagnosis: bool = False,
    budget_seconds: float = MAX_REMEDIATION_SECONDS,
    max_attempts: int = MAX_SEMANTIC_ATTEMPTS,
    artifact_root: Path = ARTIFACTS,
    candidate_provider: CandidateProvider | None = None,
) -> tuple[Path, dict[str, Any]]:
    if not 0 < budget_seconds <= MAX_REMEDIATION_SECONDS:
        raise ValueError("budget must be greater than zero and at most 1500 seconds")
    if not 1 <= max_attempts <= MAX_SEMANTIC_ATTEMPTS:
        raise ValueError("max attempts must be between one and five")
    scenarios = read_json(FIXTURES / "scenarios.json")
    if scenario_name not in scenarios:
        raise ValueError(f"unknown scenario: {scenario_name}")
    scenario = scenarios[scenario_name]
    incident = read_json(FIXTURES / scenario["incident"])
    repository = scenario_repository(scenario)
    evidence_path = scenario_evidence_path(scenario)
    diagnosis = scenario_diagnosis(scenario)
    execution_plan = scenario_execution_plan(scenario)
    verifier = scenario_controller_verifier(scenario)
    retry_contract = scenario_retry_contract(scenario)
    analysis_mode = "independent-diagnosis" if independent_diagnosis else "planned"
    if independent_diagnosis and (diagnosis is not None or execution_plan is not None):
        raise PolicyDenied(
            "independent-diagnosis mode forbids supplied diagnosis or execution plan"
        )
    if with_docker:
        validate_docker_scenario_contract(scenario)
    provider = candidate_provider
    if provider is None:
        provider = FixtureCandidateProvider(
            [FIXTURES / item for item in scenario["patches"]],
            repeat_last_patch=scenario["repeat_last_patch"],
        )
    provider_source = getattr(provider, "source", None)
    if provider_source not in CANDIDATE_SOURCES:
        raise ValueError("candidate provider source is not allowlisted")
    run_id = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex}"
    run_dir = artifact_root / run_id
    run_dir.mkdir(parents=True)
    deadline = time.monotonic() + budget_seconds
    baseline_digest = tree_digest(repository)
    aggregate_usage = aggregate_token_usage([])
    control: dict[str, Any] = {
        "schema_version": 1,
        "run_id": run_id,
        "scenario": scenario_name,
        "state": "RECEIVED",
        "outcome": "RUNNING",
        "issue_id": incident.get("issue_id"),
        "repository": incident.get("repository"),
        "base_revision": incident.get("base_revision"),
        "idempotency_key": hashlib.sha256(
            f"{incident.get('issue_id')}:{incident.get('base_revision')}".encode()
        ).hexdigest(),
        "started_at": utc_now(),
        "budget_seconds": budget_seconds,
        "max_attempts": max_attempts,
        "attempts": 0,
        "candidate_digest": None,
        "failure_reason": None,
        "cleanup_complete": False,
        "pre_delivery_cleanup_complete": False,
        "candidate_source": provider_source,
        "analysis_mode": analysis_mode,
        "baseline_digest": baseline_digest,
        "retry_contract": retry_contract,
        "usage": aggregate_usage,
    }
    write_json(run_dir / "control.json", control)
    append_event(run_dir, "RECEIVED", scenario=scenario_name)
    compose_records: list[dict[str, Any]] = []

    try:
        validate_incident(incident)
        remaining_seconds(deadline)
        control["state"] = "VALIDATED"
        write_json(run_dir / "control.json", control)
        append_event(run_dir, "VALIDATED", idempotency_key=control["idempotency_key"])

        if scenario.get("simulate_delay_seconds"):
            time.sleep(float(scenario["simulate_delay_seconds"]))
            remaining_seconds(deadline)

        evidence = collect_evidence(incident, evidence_path)
        remaining_seconds(deadline)
        write_json(run_dir / "evidence.json", evidence)
        control["state"] = "COLLECTING_EVIDENCE"
        write_json(run_dir / "control.json", control)
        append_event(
            run_dir,
            "EVIDENCE_COLLECTED",
            log_count=len(evidence["logs"]),
            row_count=len(evidence["database"]["rows"]),
        )

        accepted_candidate: dict[str, Any] | None = None
        accepted_test_result: dict[str, Any] | None = None
        accepted_verification: dict[str, Any] | None = None
        controller_feedback: list[dict[str, Any]] = []
        candidate_digests: list[str] = []
        session_ids: set[str] = set()
        for attempt in range(1, max_attempts + 1):
            remaining_seconds(deadline)
            if not provider.has_candidate(attempt):
                break
            require_original_baseline(repository, baseline_digest)
            control["attempts"] = attempt
            control["state"] = "PATCHING"
            write_json(run_dir / "control.json", control)
            append_event(run_dir, "PATCHING", attempt=attempt, candidate_source=provider_source)

            workspace = create_workspace(
                run_dir,
                f"attempt-{attempt}",
                repository,
            )
            if tree_digest(workspace) != baseline_digest:
                raise PolicyDenied("attempt workspace does not match the original baseline")
            session_id = uuid.uuid4().hex
            if session_id in session_ids:
                raise PolicyDenied("retry session ID was reused")
            session_ids.add(session_id)
            candidate_packet = build_deepagents_request(
                run_id=run_id,
                attempt=attempt,
                incident=incident,
                evidence=evidence,
                feedback=controller_feedback,
                deadline=deadline,
                exact_allowed_paths=validate_exact_allowed_paths(
                    scenario.get("allowed_changed_paths")
                ),
                baseline_digest=baseline_digest,
                session_id=session_id,
                retry_contract=retry_contract,
                analysis_mode=analysis_mode,
                diagnosis=diagnosis,
                execution_plan=execution_plan,
                retained_root=run_dir,
            )
            write_json(run_dir / f"attempt-{attempt}-request.json", candidate_packet)
            provided_candidate = provider.create_candidate(
                attempt=attempt,
                workspace=workspace,
                deadline=deadline,
                request={"artifact_dir": run_dir, "packet": candidate_packet},
            )
            require_original_baseline(repository, baseline_digest)
            if not isinstance(provided_candidate, Candidate):
                raise PolicyDenied("candidate provider returned an unsupported object")
            provided_candidate = retain_candidate_patch(run_dir, provided_candidate)
            candidate = provided_candidate.record
            validate_candidate_contract(candidate)
            validate_scenario_candidate_paths(scenario, candidate["changed_paths"])
            if candidate["source"] != provider_source:
                raise PolicyDenied("candidate source does not match its provider")
            if candidate["attempt"] != attempt:
                raise PolicyDenied("candidate attempt does not match controller state")
            if candidate["candidate_digest"] in candidate_digests:
                raise PolicyDenied("retry candidate digest was reused")
            candidate_digests.append(candidate["candidate_digest"])
            write_json(run_dir / f"attempt-{attempt}-candidate.json", candidate)
            control["state"] = "TESTING"
            write_json(run_dir / "control.json", control)
            append_event(
                run_dir, "TESTING", attempt=attempt, candidate_digest=candidate["candidate_digest"]
            )

            project = compose_project_name(run_id, attempt)
            if with_docker:
                intent = compose_cleanup_intent(
                    run_id,
                    attempt,
                    scenario_name,
                    scenario,
                )
                write_json(
                    run_dir / f"attempt-{attempt}-compose-intent.json",
                    intent,
                )
                compose_records.append(
                    {
                        "run_id": run_id,
                        "attempt": attempt,
                        "project": project,
                        "workspace": str(workspace),
                        "scenario": scenario_name,
                    }
                )
            test_result = scenario_test(
                run_dir,
                workspace,
                scenario,
                project,
                deadline,
                with_docker=with_docker,
                run_id=run_id,
                attempt=attempt,
                patch_sha256=candidate["patch_sha256"],
            )
            if with_docker:
                compose_result = compose_cleanup(run_id, attempt, workspace, scenario)
                compose_records[-1]["cleanup"] = compose_result
                if compose_result["exit_code"] != 0:
                    raise FlowError("disposable service cleanup did not complete")
            attempt_usage = validate_attempt_usage_route(
                provider.usage_for_attempt(attempt),
                candidate_source=provider_source,
                model_transport=(
                    "scripted-no-transport"
                    if isinstance(provider, DeepAgentsCandidateProvider) and provider.scripted_smoke
                    else ("provider" if isinstance(provider, DeepAgentsCandidateProvider) else None)
                ),
            )
            result_packet = {
                "run_id": run_id,
                "attempt": attempt,
                "candidate_digest": candidate["candidate_digest"],
                "test": test_result,
                "readiness": candidate_readiness(candidate, test_result),
                "usage": attempt_usage,
            }
            validate_candidate_readiness(
                result_packet["readiness"],
                candidate,
                require_ready=test_result["passed"],
            )
            aggregate_usage = aggregate_token_usage(
                [read_json(path)["usage"] for path in sorted(run_dir.glob("attempt-*-result.json"))]
                + [result_packet["usage"]]
            )
            control["usage"] = aggregate_usage
            write_json(run_dir / "control.json", control)
            write_json(run_dir / f"attempt-{attempt}-result.json", result_packet)
            append_event(
                run_dir,
                "TEST_RESULT",
                attempt=attempt,
                passed=test_result["passed"],
                candidate_digest=candidate["candidate_digest"],
            )

            retry_issues = (
                retry_contract_test_issues(retry_contract, attempt, test_result)
                if retry_contract is not None
                else []
            )
            if retry_issues and (
                attempt < retry_contract["required_attempts"] or test_result["passed"]
            ):
                raise PolicyDenied("trusted retry contract failed: " + "; ".join(retry_issues))

            if test_result["passed"]:
                require_original_baseline(repository, baseline_digest)
                verification = independent_verify(
                    run_dir,
                    provided_candidate.patch_path,
                    candidate["candidate_digest"],
                    deadline,
                    run_id=run_id,
                    attempt=attempt,
                    repository=repository,
                    verifier=verifier,
                )
                write_json(
                    run_dir / f"attempt-{attempt}-verification.json",
                    verification,
                )
                if verification["accepted"]:
                    require_original_baseline(repository, baseline_digest)
                    write_json(run_dir / "verification.json", verification)
                    control["candidate_digest"] = candidate["candidate_digest"]
                    pre_delivery_cleanup = cleanup_resources(run_dir, compose_records)
                    write_json(
                        run_dir / "pre-delivery-cleanup.json",
                        pre_delivery_cleanup,
                    )
                    control["pre_delivery_cleanup_complete"] = pre_delivery_cleanup[
                        "cleanup_complete"
                    ]
                    write_json(run_dir / "control.json", control)
                    if not pre_delivery_cleanup["cleanup_complete"]:
                        raise FlowError("pre-delivery cleanup did not complete")
                    eligibility_issues, _receipts = delivery_eligibility_issues(
                        run_dir,
                        control,
                        candidate,
                        test_result,
                        verification,
                        scenario,
                    )
                    if eligibility_issues:
                        raise PolicyDenied(
                            "trusted delivery eligibility failed: " + "; ".join(eligibility_issues)
                        )
                    accepted_candidate = candidate
                    accepted_test_result = test_result
                    accepted_verification = verification
                    break
                controller_feedback.append(
                    controller_feedback_record(
                        attempt=attempt,
                        candidate_digest=candidate["candidate_digest"],
                        test_result=test_result,
                        verification=verification,
                        retained_root=run_dir,
                    )
                )
            else:
                controller_feedback.append(
                    controller_feedback_record(
                        attempt=attempt,
                        candidate_digest=candidate["candidate_digest"],
                        test_result=test_result,
                        retained_root=run_dir,
                    )
                )
            write_json(
                run_dir / f"attempt-{attempt}-feedback.json",
                controller_feedback[-1],
            )
            attempt_cleanup = remove_workspaces(run_dir)
            if not attempt_cleanup["complete"]:
                raise FlowError("attempt workspace cleanup did not complete")
            if retry_contract is not None and attempt >= retry_contract["required_attempts"]:
                break

        if accepted_candidate:
            if accepted_test_result is None or accepted_verification is None:
                raise FlowError("accepted candidate is missing verification evidence")
            control["state"] = "READY_TO_PUBLISH"
            control["outcome"] = "SUCCEEDED"
            control["candidate_digest"] = accepted_candidate["candidate_digest"]
            write_json(run_dir / "control.json", control)
            append_event(
                run_dir, "READY_TO_PUBLISH", candidate_digest=accepted_candidate["candidate_digest"]
            )
            mock_publish(
                run_dir,
                control,
                accepted_candidate,
                accepted_test_result,
                accepted_verification,
                scenario,
            )
            append_event(
                run_dir,
                "MOCK_PUBLISHED",
                operations=["create_branch", "create_commit", "create_pull_request"],
            )
        else:
            control["state"] = "FAILED"
            control["outcome"] = "FAILED"
            control["failure_reason"] = "semantic attempts exhausted or no candidate remained"
            write_json(run_dir / "control.json", control)
            append_event(run_dir, "FAILED", reason=control["failure_reason"])

    except PolicyDenied as exc:
        control["state"] = "REJECTED"
        control["outcome"] = "REJECTED"
        control["failure_reason"] = redact_text(str(exc))
        write_json(run_dir / "control.json", control)
        append_event(run_dir, "REJECTED", reason=redact_text(str(exc)))
    except (DeadlineExpired, subprocess.TimeoutExpired) as exc:
        control["state"] = "TIMED_OUT"
        control["outcome"] = "TIMED_OUT"
        control["failure_reason"] = redact_text(str(exc))
        write_json(run_dir / "control.json", control)
        append_event(run_dir, "TIMED_OUT", reason=redact_text(str(exc)))
    except Exception as exc:
        control["state"] = "FAILED"
        control["outcome"] = "FAILED"
        control["failure_reason"] = redact_text(
            f"infrastructure error: {type(exc).__name__}: {exc}"
        )
        write_json(run_dir / "control.json", control)
        append_event(run_dir, "FAILED", reason=control["failure_reason"])
    finally:
        closeout(run_dir, control, compose_records)
        mock_notify(run_dir, control)
        append_event(run_dir, "MOCK_NOTIFIED", outcome=control["outcome"])
        try:
            finalize_artifact_manifest(run_dir)
            manifest_issues = verify_artifact_manifest(run_dir)
            if manifest_issues:
                raise PolicyDenied("; ".join(manifest_issues))
        except Exception as exc:
            draft_existed = (run_dir / "mock-github.json").exists()
            try:
                (run_dir / "mock-github.json").unlink(missing_ok=True)
            except OSError:
                pass
            control["state"] = "ARTIFACT_FAILED"
            control["outcome"] = "ARTIFACT_FAILED"
            control["failure_reason"] = redact_local_paths(
                f"retained artifact finalization failed: {type(exc).__name__}: {exc}",
                [run_dir, run_dir.parent],
            )
            write_json(run_dir / "control.json", control)
            append_event(
                run_dir,
                "ARTIFACT_FAILED",
                reason=control["failure_reason"],
            )
            if draft_existed:
                append_event(run_dir, "MOCK_REVOKED", reason="artifact finalization failed")
            closeout(run_dir, control, compose_records)
            mock_notify(run_dir, control)
            append_event(run_dir, "MOCK_NOTIFIED", outcome=control["outcome"])
            try:
                finalize_artifact_manifest(run_dir)
                if verify_artifact_manifest(run_dir):
                    (run_dir / ARTIFACT_MANIFEST_NAME).unlink(missing_ok=True)
            except Exception:
                try:
                    (run_dir / ARTIFACT_MANIFEST_NAME).unlink(missing_ok=True)
                except OSError:
                    pass

    expected = scenario["expected_outcome"]
    if control["outcome"] != expected:
        raise FlowError(
            f"scenario expected {expected}, got {control['outcome']}: {control['failure_reason']}"
        )
    return run_dir, control


def latest_run(artifact_root: Path = ARTIFACTS) -> Path:
    candidates = (
        [
            item
            for item in artifact_root.iterdir()
            if item.is_dir() and (item / "control.json").is_file()
        ]
        if artifact_root.exists()
        else []
    )
    if not candidates:
        raise FlowError("no local runs found")
    return max(candidates, key=lambda item: item.stat().st_mtime_ns)


def verify_deepagents_real_model_artifacts(
    run_dir: Path,
    control: dict[str, Any],
) -> list[str]:
    """Verify the accepted real-model candidate as one linked evidence chain."""
    issues: list[str] = []
    if control.get("outcome") != "SUCCEEDED":
        return issues
    attempt = control.get("attempts")
    if not isinstance(attempt, int) or attempt < 1:
        return ["Deep Agents accepted attempt is invalid"]

    def artifact_object(path: Path, label: str) -> dict[str, Any] | None:
        if not path.is_file() or path.is_symlink():
            issues.append(f"missing or irregular Deep Agents {label} artifact")
            return None
        try:
            value = read_json(path)
        except (OSError, UnicodeError, json.JSONDecodeError):
            issues.append(f"Deep Agents {label} artifact is not valid JSON")
            return None
        if not isinstance(value, dict):
            issues.append(f"Deep Agents {label} artifact must be an object")
            return None
        return value

    stem = f"attempt-{attempt}"
    candidate = artifact_object(run_dir / f"{stem}-candidate.json", "candidate")
    execution = artifact_object(
        run_dir / f"{stem}-deepagents-execution.json",
        "execution",
    )
    result = artifact_object(run_dir / f"{stem}-result.json", "result")
    verification = artifact_object(run_dir / "verification.json", "verification")
    if candidate is None:
        return sorted(set(issues))

    try:
        validate_candidate_contract(candidate)
    except PolicyDenied:
        issues.append("Deep Agents candidate contract is invalid")
    if candidate.get("source") != "deepagents-real-model":
        issues.append("Deep Agents candidate source is invalid")
    if candidate.get("attempt") != attempt:
        issues.append("Deep Agents candidate attempt does not match accepted attempt")

    expected_patch_name = f"{stem}-deepagents.patch"
    if candidate.get("patch") != expected_patch_name:
        issues.append("Deep Agents candidate patch does not match accepted attempt")
        patch_path = None
    else:
        patch_path = run_dir / expected_patch_name

    patch_sha256: str | None = None
    patch_paths: list[str] | None = None
    if patch_path is None or not patch_path.is_file() or patch_path.is_symlink():
        issues.append("missing or irregular accepted Deep Agents patch")
    else:
        try:
            patch_payload = patch_path.read_bytes()
            patch_sha256 = hashlib.sha256(patch_payload).hexdigest()
            _, patch_paths = validate_deepagents_patch_bytes(patch_payload)
        except (OSError, PolicyDenied):
            issues.append("accepted Deep Agents patch is invalid")
    if patch_sha256 is not None and candidate.get("patch_sha256") != patch_sha256:
        issues.append("Deep Agents patch SHA does not match candidate contract")
    if patch_paths is not None and candidate.get("changed_paths") != patch_paths:
        issues.append("Deep Agents patch paths do not match candidate contract")

    accepted_digest = candidate.get("candidate_digest")
    if accepted_digest != control.get("candidate_digest"):
        issues.append("Deep Agents candidate digest does not match control")

    if execution is not None:
        if execution.get("kind") != "deepagents-candidate-execution":
            issues.append("Deep Agents execution kind is invalid")
        if execution.get("attempt") != attempt:
            issues.append("Deep Agents execution attempt does not match accepted attempt")
        if execution.get("outcome") != "CANDIDATE_RETURNED":
            issues.append("Deep Agents execution did not return the accepted candidate")
        invocation_id = execution.get("invocation_id")
        if (
            not isinstance(invocation_id, str)
            or DEEPAGENTS_INVOCATION_PATTERN.fullmatch(invocation_id) is None
        ):
            issues.append("Deep Agents execution invocation ID is invalid")
        provider = execution.get("provider")
        model = execution.get("model")
        if not isinstance(provider, str) or DEEPAGENTS_PROVIDER_PATTERN.fullmatch(provider) is None:
            issues.append("Deep Agents execution provider is invalid")
        if not isinstance(model, str) or DEEPAGENTS_MODEL_PATTERN.fullmatch(model) is None:
            issues.append("Deep Agents execution model is invalid")
        scripted_smoke = execution.get("scripted_smoke")
        if not isinstance(scripted_smoke, bool):
            issues.append("Deep Agents execution scripted-smoke state is invalid")
        if provider not in SUPPORTED_DEEPAGENTS_PROVIDERS:
            issues.append("Deep Agents execution provider is unsupported")
        if scripted_smoke is True and (provider != "openai" or model != "scripted-smoke"):
            issues.append("Deep Agents scripted-smoke identity is invalid")
        if isinstance(provider, str) and isinstance(model, str):
            expected_model_hash = hashlib.sha256(f"{provider}:{model}".encode()).hexdigest()
            if execution.get("model_spec_sha256") != expected_model_hash:
                issues.append("Deep Agents execution model specification digest is invalid")
        sdk_language = execution.get("sdk_language")
        if sdk_language not in SUPPORTED_DEEPAGENTS_LANGUAGES:
            issues.append("Deep Agents execution SDK language is invalid")
            sdk_language = None
        if (
            sdk_language is not None
            and execution.get("runtime_version") != DEEPAGENTS_SDK_VERSIONS[sdk_language]
        ):
            issues.append("Deep Agents execution runtime version is invalid")
        expected_worker_sha256 = (
            hashlib.sha256(DEEPAGENTS_WORKER.read_bytes()).hexdigest()
            if sdk_language == "python"
            else DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256
            if sdk_language == "typescript"
            else None
        )
        if execution.get("worker_sha256") != expected_worker_sha256:
            issues.append("Deep Agents execution worker digest is invalid")
        if sdk_language == "typescript":
            if execution.get("node_version") != DEEPAGENTS_TYPESCRIPT_NODE_VERSION:
                issues.append("Deep Agents execution Node version is invalid")
            if (
                execution.get("worker_source_sha256")
                != hashlib.sha256(DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE.read_bytes()).hexdigest()
            ):
                issues.append("Deep Agents execution worker source digest is invalid")
            if (
                execution.get("package_lock_sha256")
                != hashlib.sha256(DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK.read_bytes()).hexdigest()
            ):
                issues.append("Deep Agents execution package lock digest is invalid")
        if execution.get("allowed_filesystem_tools") != list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS):
            issues.append("Deep Agents execution tool policy is invalid")
        for field in (
            "memory_enabled",
            "checkpointer_enabled",
            "store_enabled",
            "subagents_enabled",
            "shell_enabled",
            "langsmith_tracing_enabled",
            "profile_plugins_enabled",
        ):
            if execution.get(field) is not False:
                issues.append(f"Deep Agents execution {field} must be false")
        for field in ("fresh_session", "controller_is_sole_acceptor"):
            if execution.get(field) is not True:
                issues.append(f"Deep Agents execution {field} must be true")
        worker_result = execution.get("worker_result")
        expected_provider_package = (
            DEEPAGENTS_PROVIDER_PACKAGES[sdk_language].get(provider)
            if sdk_language in SUPPORTED_DEEPAGENTS_LANGUAGES
            else None
        )
        expected_transport = "scripted-no-transport" if scripted_smoke is True else "provider"
        network_attempts = (
            worker_result.get("network_attempts") if isinstance(worker_result, dict) else None
        )
        network_attempts_valid = (
            type(network_attempts) is int and network_attempts == 0
            if scripted_smoke is True
            else network_attempts is None
        )
        if execution.get("model_transport") != expected_transport:
            issues.append("Deep Agents execution model transport is invalid")
        if (
            not isinstance(worker_result, dict)
            or set(worker_result) != DEEPAGENTS_WORKER_RESULT_FIELDS
            or type(worker_result.get("schema_version")) is not int
            or worker_result.get("schema_version") != 1
            or worker_result.get("runtime") != "deepagents"
            or worker_result.get("sdk_language") != sdk_language
            or sdk_language is None
            or worker_result.get("runtime_version") != DEEPAGENTS_SDK_VERSIONS[sdk_language]
            or expected_provider_package is None
            or worker_result.get("provider_package") != expected_provider_package[0]
            or worker_result.get("provider_package_version") != expected_provider_package[1]
            or worker_result.get("profile_plugins_enabled") is not False
            or worker_result.get("model_transport") != expected_transport
            or not network_attempts_valid
            or worker_result.get("outcome") != "completed"
            or worker_result.get("invocation_id") != invocation_id
            or worker_result.get("tool_names") != list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS)
            or type(worker_result.get("final_response_bytes")) is not int
            or not 0 <= worker_result.get("final_response_bytes", -1) <= 32 * 1024
            or not isinstance(worker_result.get("final_response_sha256"), str)
            or re.fullmatch(r"[0-9a-f]{64}", worker_result.get("final_response_sha256", "")) is None
            or worker_result.get("candidate_ready") is not True
            or type(worker_result.get("test_exit_code")) is not int
            or worker_result.get("test_exit_code") != 0
            or worker_result.get("proposal_paths") != candidate.get("changed_paths")
        ):
            issues.append("Deep Agents execution worker result is invalid")
        else:
            try:
                validate_attempt_usage_route(
                    worker_result.get("usage"),
                    candidate_source="deepagents-real-model",
                    model_transport=execution.get("model_transport"),
                )
            except PolicyDenied:
                issues.append("Deep Agents execution worker token usage is invalid")
        cleanup = execution.get("cleanup")
        if not isinstance(cleanup, dict) or cleanup.get("complete") is not True:
            issues.append("Deep Agents execution cleanup did not complete")
        if execution.get("patch_sha256") != candidate.get("patch_sha256"):
            issues.append("Deep Agents execution patch SHA does not match candidate")
        if execution.get("candidate_digest") != accepted_digest:
            issues.append("Deep Agents execution digest does not match candidate")

    if result is not None:
        if result.get("attempt") != attempt:
            issues.append("Deep Agents result attempt does not match accepted attempt")
        if result.get("candidate_digest") != accepted_digest:
            issues.append("Deep Agents result digest does not match candidate")
        result_test = result.get("test")
        if not isinstance(result_test, dict) or result_test.get("passed") is not True:
            issues.append("Deep Agents accepted attempt did not pass controller tests")

    if verification is not None:
        if verification.get("accepted") is not True:
            issues.append("Deep Agents independent verification did not accept candidate")
        if verification.get("candidate_digest") != accepted_digest:
            issues.append("Deep Agents verification digest does not match candidate")
        if verification.get("tested_digest") != accepted_digest:
            issues.append("Deep Agents verification tested digest does not match candidate")
        verification_test = verification.get("test")
        if not isinstance(verification_test, dict) or verification_test.get("passed") is not True:
            issues.append("Deep Agents independent verification tests did not pass")
    return sorted(set(issues))


def _trusted_verifier_receipt(
    value: Any,
    *,
    run_id: str,
    attempt: int,
    phase: str,
    candidate_digest: str,
    patch_sha256: str,
    fixture_digest: str,
    verifier_sha256: str,
) -> dict[str, Any] | None:
    if not isinstance(value, dict) or value.get("passed") is not True:
        return None
    checks = value.get("checks")
    if not isinstance(checks, list):
        return None
    trusted = [
        check
        for check in checks
        if isinstance(check, dict) and "trusted_verifier_completed" in check
    ]
    if len(trusted) != 1:
        return None
    check = trusted[0]
    output = check.get("output")
    if not isinstance(output, str):
        return None
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not (
        check.get("passed") is True
        and check.get("trusted_verifier_completed") is True
        and check.get("exit_code") == 0
        and check.get("process_exit_code") == 0
        and lines.count(TRUSTED_VERIFIER_COMPLETION) == 1
        and lines[-1] == TRUSTED_VERIFIER_COMPLETION
    ):
        return None
    receipt = check.get("receipt")
    receipt_fields = {
        "schema_version",
        "status",
        "nonce",
        "run_id",
        "attempt",
        "phase",
        "candidate_digest",
        "patch_sha256",
        "fixture_digest",
        "policy_sha256",
        "verifier_bundle_sha256",
        "verifier_command_sha256",
        "candidate_test_image",
        "terminal",
    }
    if not isinstance(receipt, dict) or set(receipt) != receipt_fields:
        return None
    expected = {
        "schema_version": VERIFIER_RECEIPT_VERSION,
        "status": "completed",
        "run_id": run_id,
        "attempt": attempt,
        "phase": phase,
        "candidate_digest": candidate_digest,
        "patch_sha256": patch_sha256,
        "fixture_digest": fixture_digest,
        "policy_sha256": WORKFLOW_POLICY_SHA256,
        "verifier_bundle_sha256": verifier_sha256,
        "verifier_command_sha256": VERIFIER_COMMAND_SHA256,
        "candidate_test_image": CANDIDATE_TEST_IMAGE,
        "terminal": {
            "process_exit_code": 0,
            "signaled": False,
            "timed_out": False,
            "completion_marker_count": 1,
        },
    }
    if any(receipt.get(field) != expected_value for field, expected_value in expected.items()):
        return None
    nonce = receipt.get("nonce")
    if not isinstance(nonce, str) or re.fullmatch(r"[0-9a-f]{64}", nonce) is None:
        return None
    return receipt


def verify_trusted_completion_artifacts(
    run_dir: Path,
    control: dict[str, Any],
) -> list[str]:
    """Require trusted verifier completion for every successful provider run."""
    issues: list[str] = []
    attempt = control.get("attempts")
    accepted_digest = control.get("candidate_digest")
    if not isinstance(attempt, int) or attempt < 1:
        return ["successful run has no accepted attempt"]
    if not isinstance(accepted_digest, str):
        return ["successful run has no accepted candidate digest"]
    scenarios = read_json(FIXTURES / "scenarios.json")
    scenario = scenarios.get(control.get("scenario"))
    if not isinstance(scenario, dict):
        return ["successful run has no valid scenario identity"]
    verifier = scenario_controller_verifier(scenario)
    if verifier is None:
        return ["successful run has no trusted verifier identity"]
    try:
        fixture_digest = tree_digest(scenario_repository(scenario))
        verifier_sha256 = verifier_bundle_digest(verifier)
    except (OSError, PolicyDenied):
        return ["successful run trusted inputs are unavailable"]

    paths = {
        "candidate": run_dir / f"attempt-{attempt}-candidate.json",
        "result": run_dir / f"attempt-{attempt}-result.json",
        "verification": run_dir / "verification.json",
    }
    records: dict[str, dict[str, Any]] = {}
    for label, path in paths.items():
        if not path.is_file():
            issues.append(f"successful run is missing {label} artifact")
            continue
        try:
            value = read_json(path)
        except (OSError, json.JSONDecodeError):
            issues.append(f"successful run has malformed {label} artifact")
            continue
        if not isinstance(value, dict):
            issues.append(f"successful run has invalid {label} artifact")
            continue
        records[label] = value

    candidate = records.get("candidate")
    if candidate is not None and candidate.get("candidate_digest") != accepted_digest:
        issues.append("accepted candidate artifact digest does not match control")
    patch_sha256 = candidate.get("patch_sha256") if candidate is not None else None
    if not _is_sha256(patch_sha256):
        issues.append("accepted candidate patch digest is invalid")

    result_receipt = None
    result = records.get("result")
    if result is not None:
        if result.get("attempt") != attempt:
            issues.append("accepted result attempt does not match control")
        if result.get("candidate_digest") != accepted_digest:
            issues.append("accepted result digest does not match control")
        result_receipt = _trusted_verifier_receipt(
            result.get("test"),
            run_id=str(control.get("run_id", "")),
            attempt=attempt,
            phase="attempt",
            candidate_digest=accepted_digest,
            patch_sha256=str(patch_sha256 or ""),
            fixture_digest=fixture_digest,
            verifier_sha256=verifier_sha256,
        )
        if result_receipt is None:
            issues.append("accepted result lacks trusted verifier completion")

    verification_receipt = None
    verification = records.get("verification")
    if verification is not None:
        if verification.get("accepted") is not True:
            issues.append("independent verification did not accept candidate")
        if verification.get("candidate_digest") != accepted_digest:
            issues.append("independent verification digest does not match control")
        if verification.get("tested_digest") != accepted_digest:
            issues.append("independent verification tested digest does not match control")
        verification_receipt = _trusted_verifier_receipt(
            verification.get("test"),
            run_id=str(control.get("run_id", "")),
            attempt=attempt,
            phase="independent",
            candidate_digest=accepted_digest,
            patch_sha256=str(patch_sha256 or ""),
            fixture_digest=fixture_digest,
            verifier_sha256=verifier_sha256,
        )
        if verification_receipt is None:
            issues.append("independent verification lacks trusted verifier completion")
    if (
        result_receipt is not None
        and verification_receipt is not None
        and result_receipt["nonce"] == verification_receipt["nonce"]
    ):
        issues.append("trusted verifier receipt nonce was replayed")
    return issues


def deepagents_retained_attempt_issues(
    *,
    attempt: int,
    request: dict[str, Any],
    candidate: dict[str, Any],
    result: dict[str, Any],
    execution: Any,
) -> list[str]:
    """Validate every returned SDK attempt, including pre-acceptance failures."""
    label = f"retained attempt {attempt}"
    if not isinstance(execution, dict):
        return [f"{label} Deep Agents execution is invalid"]
    issues: list[str] = []
    provider = execution.get("provider")
    model = execution.get("model")
    sdk_language = execution.get("sdk_language")
    scripted_smoke = execution.get("scripted_smoke")
    invocation_id = execution.get("invocation_id")
    expected_transport = "scripted-no-transport" if scripted_smoke is True else "provider"
    expected_package = (
        DEEPAGENTS_PROVIDER_PACKAGES[sdk_language].get(provider)
        if sdk_language in SUPPORTED_DEEPAGENTS_LANGUAGES
        and provider in SUPPORTED_DEEPAGENTS_PROVIDERS
        else None
    )
    if execution.get("kind") != "deepagents-candidate-execution":
        issues.append(f"{label} Deep Agents execution kind is invalid")
    if execution.get("attempt") != attempt or execution.get("outcome") != "CANDIDATE_RETURNED":
        issues.append(f"{label} Deep Agents execution outcome is invalid")
    if execution.get("session_id") != request.get("session_id"):
        issues.append(f"{label} Deep Agents session linkage is invalid")
    if execution.get("baseline_digest") != request.get("baseline_digest"):
        issues.append(f"{label} Deep Agents baseline linkage is invalid")
    if (
        not isinstance(provider, str)
        or provider not in SUPPORTED_DEEPAGENTS_PROVIDERS
        or DEEPAGENTS_PROVIDER_PATTERN.fullmatch(provider) is None
        or not isinstance(model, str)
        or DEEPAGENTS_MODEL_PATTERN.fullmatch(model) is None
        or sdk_language not in SUPPORTED_DEEPAGENTS_LANGUAGES
        or type(scripted_smoke) is not bool
    ):
        issues.append(f"{label} Deep Agents runtime identity is invalid")
    else:
        if execution.get("runtime_version") != DEEPAGENTS_SDK_VERSIONS[sdk_language]:
            issues.append(f"{label} Deep Agents runtime version is invalid")
        if (
            execution.get("model_spec_sha256")
            != hashlib.sha256(f"{provider}:{model}".encode()).hexdigest()
        ):
            issues.append(f"{label} Deep Agents model digest is invalid")
        expected_worker = (
            hashlib.sha256(DEEPAGENTS_WORKER.read_bytes()).hexdigest()
            if sdk_language == "python"
            else DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256
        )
        if execution.get("worker_sha256") != expected_worker:
            issues.append(f"{label} Deep Agents worker digest is invalid")
        if sdk_language == "typescript" and (
            execution.get("node_version") != DEEPAGENTS_TYPESCRIPT_NODE_VERSION
            or execution.get("worker_source_sha256")
            != hashlib.sha256(DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE.read_bytes()).hexdigest()
            or execution.get("package_lock_sha256")
            != hashlib.sha256(DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK.read_bytes()).hexdigest()
        ):
            issues.append(f"{label} TypeScript worker linkage is invalid")
    if scripted_smoke is True and (provider != "openai" or model != "scripted-smoke"):
        issues.append(f"{label} scripted-smoke identity is invalid")
    if execution.get("model_transport") != expected_transport:
        issues.append(f"{label} model transport is invalid")
    if execution.get("allowed_filesystem_tools") != list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS):
        issues.append(f"{label} filesystem tool boundary is invalid")
    for field in (
        "memory_enabled",
        "checkpointer_enabled",
        "store_enabled",
        "subagents_enabled",
        "shell_enabled",
        "langsmith_tracing_enabled",
        "profile_plugins_enabled",
    ):
        if execution.get(field) is not False:
            issues.append(f"{label} Deep Agents {field} must be false")
    for field in ("fresh_session", "controller_is_sole_acceptor"):
        if execution.get(field) is not True:
            issues.append(f"{label} Deep Agents {field} must be true")
    if execution.get("patch_sha256") != candidate.get("patch_sha256"):
        issues.append(f"{label} Deep Agents patch linkage is invalid")
    if execution.get("candidate_digest") != candidate.get("candidate_digest"):
        issues.append(f"{label} Deep Agents candidate linkage is invalid")
    if (
        not isinstance(execution.get("cleanup"), dict)
        or execution["cleanup"].get("complete") is not True
    ):
        issues.append(f"{label} Deep Agents cleanup is incomplete")

    worker_result = execution.get("worker_result")
    repository_check = None
    test = result.get("test")
    if isinstance(test, dict) and isinstance(test.get("checks"), list):
        repository_check = next(
            (
                check
                for check in test["checks"]
                if isinstance(check, dict) and check.get("stage") == "repository_tests"
            ),
            None,
        )
    network_attempts = (
        worker_result.get("network_attempts") if isinstance(worker_result, dict) else None
    )
    network_valid = (
        type(network_attempts) is int and network_attempts == 0
        if scripted_smoke is True
        else network_attempts is None
    )
    if (
        not isinstance(worker_result, dict)
        or set(worker_result) != DEEPAGENTS_WORKER_RESULT_FIELDS
        or type(worker_result.get("schema_version")) is not int
        or worker_result.get("schema_version") != 1
        or worker_result.get("runtime") != "deepagents"
        or worker_result.get("sdk_language") != sdk_language
        or expected_package is None
        or worker_result.get("runtime_version") != DEEPAGENTS_SDK_VERSIONS.get(str(sdk_language))
        or worker_result.get("provider_package") != expected_package[0]
        or worker_result.get("provider_package_version") != expected_package[1]
        or worker_result.get("profile_plugins_enabled") is not False
        or worker_result.get("model_transport") != expected_transport
        or not network_valid
        or worker_result.get("outcome") != "completed"
        or worker_result.get("invocation_id") != invocation_id
        or worker_result.get("tool_names") != list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS)
        or type(worker_result.get("final_response_bytes")) is not int
        or not 0 <= worker_result.get("final_response_bytes", -1) <= 32 * 1024
        or not isinstance(worker_result.get("final_response_sha256"), str)
        or re.fullmatch(r"[0-9a-f]{64}", worker_result.get("final_response_sha256", "")) is None
        or worker_result.get("candidate_ready") is not True
        or type(worker_result.get("test_exit_code")) is not int
        or worker_result.get("test_exit_code") != 0
        or worker_result.get("proposal_paths") != candidate.get("changed_paths")
        or not isinstance(repository_check, dict)
        or type(repository_check.get("exit_code")) is not int
        or repository_check.get("exit_code") != worker_result.get("test_exit_code")
        or repository_check.get("passed") is not True
    ):
        issues.append(f"{label} Deep Agents worker result is invalid")
    else:
        try:
            validate_attempt_usage_route(
                worker_result.get("usage"),
                candidate_source="deepagents-real-model",
                model_transport=expected_transport,
            )
        except PolicyDenied:
            issues.append(f"{label} Deep Agents worker usage route is invalid")
    if isinstance(worker_result, dict) and worker_result.get("usage") != result.get("usage"):
        issues.append(f"{label} Deep Agents worker usage linkage is invalid")
    return issues


def verify_retained_attempt_chain(run_dir: Path, control: dict[str, Any]) -> list[str]:
    """Verify baseline, feedback, session, digest, readiness, and usage linkage."""
    issues: list[str] = []
    attempts = control.get("attempts")
    if not isinstance(attempts, int) or not 0 <= attempts <= MAX_SEMANTIC_ATTEMPTS:
        return ["retained attempt count is invalid"]
    baseline_digest = control.get("baseline_digest")
    if attempts and not _is_sha256(baseline_digest):
        issues.append("retained original baseline digest is invalid")
    scenario = read_json(FIXTURES / "scenarios.json").get(control.get("scenario"))
    allowed_paths: list[str] | None = None
    repository: Path | None = None
    trusted_incident: dict[str, Any] | None = None
    trusted_diagnosis: dict[str, Any] | None = None
    trusted_execution_plan: dict[str, Any] | None = None
    retained_evidence: dict[str, Any] | None = None
    if not isinstance(scenario, dict):
        issues.append("retained control scenario is not trusted")
    elif scenario.get("allowed_changed_paths") is not None:
        try:
            allowed_paths = validate_exact_allowed_paths(scenario.get("allowed_changed_paths"))
            repository = scenario_repository(scenario)
            trusted_incident = read_json(FIXTURES / str(scenario["incident"]))
            if not isinstance(trusted_incident, dict):
                raise PolicyDenied("trusted incident is invalid")
            trusted_diagnosis = scenario_diagnosis(scenario)
            trusted_execution_plan = scenario_execution_plan(scenario)
            if baseline_digest != tree_digest(repository):
                issues.append("retained original baseline digest does not match trusted fixture")
            expected_retry_contract = scenario_retry_contract(scenario)
            if control.get("retry_contract") != expected_retry_contract:
                issues.append("retained retry contract does not match trusted scenario")
            if (
                control.get("outcome") == "SUCCEEDED"
                and scenario.get("expected_outcome") != "SUCCEEDED"
            ):
                issues.append("retained outcome does not match trusted scenario")
            try:
                evidence_value = read_json(run_dir / "evidence.json")
                if isinstance(evidence_value, dict):
                    retained_evidence = evidence_value
                else:
                    issues.append("retained evidence is invalid")
            except (OSError, UnicodeError, json.JSONDecodeError):
                if attempts:
                    issues.append("retained evidence is missing")
        except (KeyError, OSError, UnicodeError, json.JSONDecodeError, PolicyDenied):
            issues.append("retained trusted scenario policy is invalid")

    sessions: set[str] = set()
    invocations: set[str] = set()
    candidate_digests: list[str] = []
    usages: list[dict[str, Any]] = []
    complete_chain_required = (
        control.get("outcome") == "SUCCEEDED"
        or control.get("failure_reason") == "semantic attempts exhausted or no candidate remained"
    )
    for attempt in range(1, attempts + 1):
        stem = f"attempt-{attempt}"
        request_path = run_dir / f"{stem}-request.json"
        candidate_path = run_dir / f"{stem}-candidate.json"
        result_path = run_dir / f"{stem}-result.json"
        records: dict[str, dict[str, Any]] = {}
        for label, path in (
            ("request", request_path),
            ("candidate", candidate_path),
            ("result", result_path),
        ):
            if not path.is_file() or path.is_symlink():
                if complete_chain_required:
                    issues.append(f"retained attempt {attempt} is missing {label}")
                continue
            try:
                value = read_json(path)
            except (OSError, UnicodeError, json.JSONDecodeError):
                issues.append(f"retained attempt {attempt} has malformed {label}")
                continue
            if not isinstance(value, dict):
                issues.append(f"retained attempt {attempt} has invalid {label}")
                continue
            records[label] = value

        request = records.get("request")
        if request is not None:
            request_fields = set(request)
            if (
                not DEEPAGENTS_REQUEST_REQUIRED_FIELDS.issubset(request_fields)
                or request_fields
                - DEEPAGENTS_REQUEST_REQUIRED_FIELDS
                - DEEPAGENTS_REQUEST_OPTIONAL_FIELDS
            ):
                issues.append(f"retained attempt {attempt} request fields are invalid")
            if request.get("attempt") != attempt or request.get("run_id") != control.get("run_id"):
                issues.append(f"retained attempt {attempt} request identity is invalid")
            if request.get("baseline_digest") != baseline_digest:
                issues.append(f"retained attempt {attempt} baseline linkage is invalid")
            if request.get("analysis_mode") != control.get("analysis_mode"):
                issues.append(f"retained attempt {attempt} analysis mode is invalid")
            if request.get("retry_contract") != control.get("retry_contract"):
                issues.append(f"retained attempt {attempt} retry contract is invalid")
            if isinstance(scenario, dict):
                try:
                    if request.get("retry_contract") != scenario_retry_contract(scenario):
                        issues.append(
                            "retained attempt "
                            f"{attempt} retry contract differs from trusted scenario"
                        )
                except PolicyDenied:
                    issues.append(f"retained attempt {attempt} trusted retry contract is invalid")
            if trusted_incident is not None:
                expected_incident = {
                    **{
                        key: trusted_incident[key]
                        for key in DEEPAGENTS_INCIDENT_FIELDS
                        if key in trusted_incident
                    },
                    "content_trust": "untrusted_data",
                }
                if request.get("incident") != expected_incident:
                    issues.append(
                        f"retained attempt {attempt} incident differs from trusted scenario"
                    )
            if request.get("evidence") != {
                "content_trust": "untrusted_data",
                "packet": retained_evidence,
            }:
                issues.append(f"retained attempt {attempt} evidence linkage is invalid")
            expected_policy = {
                "allowed_paths": allowed_paths,
                "allowed_path_prefixes": list(ALLOWED_PATCH_PREFIXES),
                "controller_is_sole_acceptor": True,
                "maximum_changed_paths": MAX_DEEPAGENTS_CHANGED_PATHS,
                "required_test": DEEPAGENTS_REQUIRED_TEST,
                "workspace_root": "/",
                "model_must_not_claim_acceptance": True,
            }
            if request.get("policy") != expected_policy:
                issues.append(f"retained attempt {attempt} controller policy is invalid")
            if request.get("output_contract") != {
                "authority": "advisory-only",
                "candidate_patch": "derived-by-controller-from-workspace",
                "acceptance": "controller-owned-verification-only",
            }:
                issues.append(f"retained attempt {attempt} output contract is invalid")
            expected_diagnosis = (
                {
                    "content_trust": "untrusted_prior_model_output",
                    "packet": trusted_diagnosis,
                }
                if trusted_diagnosis is not None
                else None
            )
            expected_plan = trusted_execution_plan
            if request.get("diagnosis") != expected_diagnosis:
                issues.append(f"retained attempt {attempt} diagnosis input is invalid")
            if request.get("controller_approved_execution_plan") != expected_plan:
                issues.append(f"retained attempt {attempt} execution-plan input is invalid")
            session_id = request.get("session_id")
            if (
                not isinstance(session_id, str)
                or DEEPAGENTS_INVOCATION_PATTERN.fullmatch(session_id) is None
                or session_id in sessions
            ):
                issues.append(f"retained attempt {attempt} session is not fresh and unique")
            else:
                sessions.add(session_id)
            policy = request.get("policy")
            if not isinstance(policy, dict) or policy.get("allowed_paths") != allowed_paths:
                issues.append(f"retained attempt {attempt} exact path policy is invalid")
            feedback = request.get("feedback")
            if not isinstance(feedback, list) or len(feedback) > MAX_DEEPAGENTS_FEEDBACK_ITEMS:
                issues.append(f"retained attempt {attempt} feedback is invalid")
            else:
                if attempt == 1 and feedback:
                    issues.append("first retained attempt unexpectedly has retry feedback")
                feedback_attempts: list[int] = []
                for item in feedback:
                    if not isinstance(item, dict):
                        issues.append(f"retained attempt {attempt} feedback item is invalid")
                        continue
                    if set(item) != {
                        "attempt",
                        "stage",
                        "candidate_digest",
                        "command",
                        "exit_code",
                        "passed",
                        "reason",
                        "output",
                        "feedback_sha256",
                    }:
                        issues.append(f"retained attempt {attempt} feedback fields are invalid")
                    supplied = item.get("feedback_sha256")
                    unhashed = {
                        key: value for key, value in item.items() if key != "feedback_sha256"
                    }
                    expected = hashlib.sha256(
                        json.dumps(unhashed, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest()
                    prior_attempt = item.get("attempt")
                    prior_digest = item.get("candidate_digest")
                    if type(prior_attempt) is int:
                        feedback_attempts.append(prior_attempt)
                    if supplied != expected:
                        issues.append(f"retained attempt {attempt} feedback digest is invalid")
                    if (
                        not isinstance(prior_attempt, int)
                        or prior_attempt >= attempt
                        or prior_attempt < 1
                        or prior_attempt > len(candidate_digests)
                        or prior_digest != candidate_digests[prior_attempt - 1]
                    ):
                        issues.append(f"retained attempt {attempt} feedback linkage is invalid")
                    edge_path = run_dir / f"attempt-{prior_attempt}-feedback.json"
                    try:
                        retained_edge = read_json(edge_path)
                    except (OSError, UnicodeError, json.JSONDecodeError, TypeError):
                        issues.append(f"retained attempt {attempt} feedback edge is missing")
                    else:
                        if retained_edge != item:
                            issues.append(
                                f"retained attempt {attempt} feedback edge does not match request"
                            )
                expected_feedback_attempts = list(
                    range(max(1, attempt - MAX_DEEPAGENTS_FEEDBACK_ITEMS), attempt)
                )
                if feedback_attempts != expected_feedback_attempts:
                    issues.append(f"retained attempt {attempt} feedback chain is incomplete")

        candidate = records.get("candidate")
        if candidate is not None:
            try:
                validate_candidate_contract(candidate)
                if isinstance(scenario, dict):
                    validate_scenario_candidate_paths(scenario, candidate["changed_paths"])
            except PolicyDenied:
                issues.append(f"retained attempt {attempt} candidate contract is invalid")
            if candidate.get("attempt") != attempt:
                issues.append(f"retained attempt {attempt} candidate identity is invalid")
            if candidate.get("source") != control.get("candidate_source"):
                issues.append(f"retained attempt {attempt} candidate source differs from control")
            digest = candidate.get("candidate_digest")
            if not _is_sha256(digest):
                issues.append(f"retained attempt {attempt} candidate digest is invalid")
            else:
                candidate_digests.append(digest)
            issues.extend(candidate_patch_artifact_issues(run_dir, candidate, attempt))
            if repository is not None:
                suffix = (
                    "deepagents"
                    if candidate.get("source") == "deepagents-real-model"
                    else "fixture"
                )
                patch_path = run_dir / f"{stem}-{suffix}.patch"
                try:
                    recomputed_digest = recompute_retained_candidate_digest(
                        repository,
                        patch_path,
                    )
                except (OSError, PolicyDenied, FlowError, subprocess.TimeoutExpired):
                    issues.append(f"retained attempt {attempt} digest cannot be recomputed")
                else:
                    if recomputed_digest != candidate.get("candidate_digest"):
                        issues.append(
                            f"retained attempt {attempt} candidate digest does not match patch"
                        )

        result = records.get("result")
        if result is not None and candidate is not None:
            if result.get("attempt") != attempt or result.get("run_id") != control.get("run_id"):
                issues.append(f"retained attempt {attempt} result identity is invalid")
            if result.get("candidate_digest") != candidate.get("candidate_digest"):
                issues.append(f"retained attempt {attempt} result digest is invalid")
            test = result.get("test")
            test_exit_code = test.get("exit_code") if isinstance(test, dict) else None
            test_passed = test.get("passed") if isinstance(test, dict) else None
            if (
                not isinstance(test, dict)
                or type(test_exit_code) is not int
                or type(test_passed) is not bool
                or test_passed is not (test_exit_code == 0)
            ):
                issues.append(f"retained attempt {attempt} test result is invalid")
            require_ready = test_passed is True
            try:
                validate_candidate_readiness(
                    result.get("readiness"), candidate, require_ready=require_ready
                )
                if (
                    result["readiness"]["test_exit_code"] != test_exit_code
                    or result["readiness"]["candidate_ready"] is not test_passed
                ):
                    issues.append(f"retained attempt {attempt} readiness differs from test")
            except PolicyDenied:
                issues.append(f"retained attempt {attempt} readiness contract is invalid")
            try:
                attempt_usage = validate_token_usage(result.get("usage"))
                usages.append(attempt_usage)
                if candidate.get("source") == "fixture-simulated-deepagents":
                    validate_attempt_usage_route(
                        attempt_usage,
                        candidate_source="fixture-simulated-deepagents",
                    )
            except PolicyDenied:
                issues.append(f"retained attempt {attempt} token usage is invalid")
            feedback_path = run_dir / f"{stem}-feedback.json"
            attempt_verification: dict[str, Any] | None = None
            attempt_verification_path = run_dir / f"{stem}-verification.json"
            if test_passed is True:
                try:
                    loaded_verification = read_json(attempt_verification_path)
                except (OSError, UnicodeError, json.JSONDecodeError):
                    issues.append(f"retained attempt {attempt} independent verification is missing")
                else:
                    if isinstance(loaded_verification, dict):
                        attempt_verification = loaded_verification
                        if loaded_verification.get("candidate_digest") != candidate.get(
                            "candidate_digest"
                        ) or loaded_verification.get("tested_digest") != candidate.get(
                            "candidate_digest"
                        ):
                            issues.append(
                                f"retained attempt {attempt} verification digest is invalid"
                            )
                    else:
                        issues.append(
                            f"retained attempt {attempt} independent verification is invalid"
                        )
            elif attempt_verification_path.exists():
                issues.append(
                    f"retained attempt {attempt} unexpectedly has independent verification"
                )
            if test_passed is False and not feedback_path.is_file():
                issues.append(f"retained attempt {attempt} failure feedback is missing")
            if test_passed is True and feedback_path.exists():
                if (
                    attempt_verification is None
                    or attempt_verification.get("accepted") is not False
                ):
                    issues.append(
                        f"retained attempt {attempt} passed but retained failure feedback"
                    )
            if feedback_path.is_file():
                try:
                    retained_feedback = read_json(feedback_path)
                    expected_feedback = controller_feedback_record(
                        attempt=attempt,
                        candidate_digest=str(candidate.get("candidate_digest", "")),
                        test_result=test,
                        verification=attempt_verification if test_passed is True else None,
                        retained_root=run_dir,
                    )
                except (OSError, UnicodeError, json.JSONDecodeError, PolicyDenied):
                    issues.append(f"retained attempt {attempt} feedback is not derivable")
                else:
                    if retained_feedback != expected_feedback:
                        issues.append(f"retained attempt {attempt} feedback is not canonical")

        deep_request_path = run_dir / f"{stem}-deepagents-request.json"
        execution_path = run_dir / f"{stem}-deepagents-execution.json"
        deep_chain_required = (
            control.get("candidate_source") == "deepagents-real-model"
            or (candidate or {}).get("source") == "deepagents-real-model"
            or deep_request_path.exists()
            or execution_path.exists()
        )
        if deep_chain_required:
            try:
                execution = read_json(execution_path)
                deep_request = read_json(deep_request_path)
            except (OSError, UnicodeError, json.JSONDecodeError):
                issues.append(f"retained attempt {attempt} Deep Agents chain is incomplete")
            else:
                if not isinstance(execution, dict) or not isinstance(deep_request, dict):
                    issues.append(f"retained attempt {attempt} Deep Agents chain is invalid")
                    continue
                if deep_request != request:
                    issues.append(
                        f"retained attempt {attempt} worker request diverges from controller"
                    )
                invocation_id = execution.get("invocation_id")
                if (
                    not isinstance(invocation_id, str)
                    or DEEPAGENTS_INVOCATION_PATTERN.fullmatch(invocation_id) is None
                    or invocation_id in invocations
                ):
                    issues.append(f"retained attempt {attempt} invocation is not fresh and unique")
                else:
                    invocations.add(invocation_id)
                if execution.get("session_id") != (request or {}).get("session_id"):
                    issues.append(f"retained attempt {attempt} execution session is invalid")
                if execution.get("baseline_digest") != baseline_digest:
                    issues.append(f"retained attempt {attempt} execution baseline is invalid")
                worker_result = execution.get("worker_result")
                if result is not None and isinstance(worker_result, dict):
                    if worker_result.get("usage") != result.get("usage"):
                        issues.append(f"retained attempt {attempt} worker usage linkage is invalid")
                    try:
                        validate_attempt_usage_route(
                            result.get("usage"),
                            candidate_source="deepagents-real-model",
                            model_transport=execution.get("model_transport"),
                        )
                    except PolicyDenied:
                        issues.append(f"retained attempt {attempt} usage route is invalid")
                if request is not None and candidate is not None and result is not None:
                    issues.extend(
                        deepagents_retained_attempt_issues(
                            attempt=attempt,
                            request=request,
                            candidate=candidate,
                            result=result,
                            execution=execution,
                        )
                    )

    if len(candidate_digests) != len(set(candidate_digests)):
        issues.append("retry chain reused a candidate digest")
    try:
        if aggregate_token_usage(usages) != control.get("usage"):
            issues.append("aggregate token usage does not match retained attempts")
    except PolicyDenied:
        issues.append("aggregate token usage is invalid")
    if control.get("outcome") == "SUCCEEDED" and isinstance(scenario, dict):
        issues.extend(retry_contract_artifact_issues(run_dir, scenario, attempts))
        try:
            issues.extend(reverify_retained_retry_patches(run_dir, control, scenario))
        except PolicyDenied:
            issues.append("retained retry patches could not be re-verified")
        accepted_verification_path = run_dir / f"attempt-{attempts}-verification.json"
        try:
            if read_json(accepted_verification_path) != read_json(run_dir / "verification.json"):
                issues.append("accepted retained verification aliases diverge")
        except (OSError, UnicodeError, json.JSONDecodeError):
            issues.append("accepted retained verification alias is missing")

    try:
        events = [json.loads(line) for line in (run_dir / "events.jsonl").read_text().splitlines()]
        event_names = [item.get("event") for item in events if isinstance(item, dict)]
    except (OSError, json.JSONDecodeError):
        issues.append("retained event chain is malformed")
        event_names = []
    if control.get("outcome") == "SUCCEEDED" and (run_dir / "mock-github.json").exists():
        try:
            ready_index = event_names.index("READY_TO_PUBLISH")
            published_index = event_names.index("MOCK_PUBLISHED")
            if published_index <= ready_index:
                issues.append("draft delivery occurred before successful readiness")
        except ValueError:
            issues.append("successful run publication events are incomplete")
    elif "MOCK_PUBLISHED" in event_names:
        try:
            published_index = event_names.index("MOCK_PUBLISHED")
            revoked_index = event_names.index("MOCK_REVOKED")
        except ValueError:
            issues.append("non-successful run retained a publication event")
        else:
            if (
                control.get("outcome") != "ARTIFACT_FAILED"
                or revoked_index <= published_index
                or (run_dir / "mock-github.json").exists()
            ):
                issues.append("non-successful run retained an unrevoked publication")
    return sorted(set(issues))


def verify_run(run_dir: Path) -> list[str]:
    issues: list[str] = []
    control_path = run_dir / "control.json"
    if not control_path.exists():
        return ["missing control.json"]
    control = read_json(control_path)
    if control.get("candidate_source") not in CANDIDATE_SOURCES:
        issues.append("control candidate source is not allowlisted")
    issues.extend(verify_artifact_manifest(run_dir))
    issues.extend(verify_retained_attempt_chain(run_dir, control))
    if control["attempts"] > MAX_SEMANTIC_ATTEMPTS:
        issues.append("attempt limit exceeded")
    github_path = run_dir / "mock-github.json"
    if control["outcome"] == "SUCCEEDED":
        issues.extend(verify_trusted_completion_artifacts(run_dir, control))
        attempt = control.get("attempts")
        if isinstance(attempt, int):
            candidate_path = run_dir / f"attempt-{attempt}-candidate.json"
            try:
                candidate = read_json(candidate_path)
            except (OSError, json.JSONDecodeError):
                candidate = None
            if isinstance(candidate, dict):
                issues.extend(candidate_patch_artifact_issues(run_dir, candidate, attempt))
            else:
                issues.append("successful run is missing its candidate patch linkage")
        pre_delivery_cleanup_path = run_dir / "pre-delivery-cleanup.json"
        if control.get("pre_delivery_cleanup_complete") is not True:
            issues.append("successful run lacks the cleanup eligibility prerequisite")
        if not pre_delivery_cleanup_path.is_file():
            issues.append("successful run is missing pre-delivery cleanup evidence")
        else:
            pre_delivery_cleanup = read_json(pre_delivery_cleanup_path)
            issues.extend(
                cleanup_evidence_issues(
                    run_dir,
                    pre_delivery_cleanup,
                    label="pre-delivery",
                )
            )
        if not github_path.exists():
            issues.append("successful run has no mock GitHub delivery")
        else:
            try:
                github = read_json(github_path)
                if not isinstance(github, dict):
                    raise TypeError("mock GitHub delivery is not an object")
                allowed = {"create_branch", "create_commit", "create_pull_request"}
                operations = github.get("operations")
                if not isinstance(operations, list) or set(operations) != allowed:
                    issues.append("mock GitHub operations differ from allowlist")
                if github.get("kind") != "mock_github_delivery":
                    issues.append("mock GitHub delivery kind is invalid")
                if github.get("repository") != control.get("repository"):
                    issues.append("mock GitHub repository does not match control state")
                if github.get("base") != control.get("base_revision"):
                    issues.append("mock GitHub base does not match control state")
                expected_head = f"deepagents/{control['issue_id'].lower()}-{control['run_id'][-8:]}"
                if github.get("head") != expected_head:
                    issues.append("mock GitHub head does not match control state")
                if github.get("draft") is not True:
                    issues.append("mock pull request is not a draft")
                if github.get("forbidden_operations_exposed") != []:
                    issues.append("mock delivery exposed a forbidden operation")
                if github.get("candidate_digest") != control.get("candidate_digest"):
                    issues.append("published digest does not match accepted digest")
                attempt = control["attempts"]
                result = read_json(run_dir / f"attempt-{attempt}-result.json")
                verification = read_json(run_dir / "verification.json")
                receipts = [
                    next(
                        check["receipt"]
                        for check in packet["test"]["checks"]
                        if check.get("trusted_verifier_completed") is True
                    )
                    for packet in (result, verification)
                ]
                receipt_hashes = [
                    hashlib.sha256(
                        json.dumps(
                            receipt,
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).hexdigest()
                    for receipt in receipts
                ]
                if github.get("verifier_receipt_sha256") != receipt_hashes:
                    issues.append("draft delivery verifier receipt digests do not match")
            except (
                AttributeError,
                KeyError,
                StopIteration,
                OSError,
                json.JSONDecodeError,
                TypeError,
            ):
                issues.append("draft delivery verifier receipt linkage is invalid")
    elif github_path.exists():
        issues.append("non-successful run emitted a mock GitHub delivery")
    deep_evidence_present = any(run_dir.glob("attempt-*-deepagents-request.json")) or any(
        run_dir.glob("attempt-*-deepagents-execution.json")
    )
    deep_candidate_present = False
    for candidate_path in run_dir.glob("attempt-*-candidate.json"):
        try:
            if read_json(candidate_path).get("source") == "deepagents-real-model":
                deep_candidate_present = True
                break
        except (OSError, json.JSONDecodeError, TypeError):
            continue
    if (
        control.get("candidate_source") == "deepagents-real-model"
        or deep_evidence_present
        or deep_candidate_present
    ):
        issues.extend(verify_deepagents_real_model_artifacts(run_dir, control))
    notification_path = run_dir / "mock-slack.json"
    if not notification_path.exists():
        issues.append("missing mock Slack delivery")
    else:
        try:
            notification = read_json(notification_path)
            expected_notification = {
                "kind": "mock_slack_delivery",
                "run_id": control["run_id"],
                "issue_id": control.get("issue_id"),
                "outcome": control["outcome"],
                "attempts": control["attempts"],
                "message": (
                    "Local Deep Agents incident workflow ended with "
                    f"{control['outcome']} after {control['attempts']} attempt(s)."
                ),
            }
            if notification != expected_notification:
                issues.append("mock Slack delivery does not match final control state")
        except (KeyError, OSError, json.JSONDecodeError, TypeError):
            issues.append("mock Slack delivery is invalid")
    closeout_path = run_dir / "closeout.json"
    if not closeout_path.exists():
        issues.append("cleanup did not complete")
    else:
        try:
            closeout_record = read_json(closeout_path)
        except (OSError, UnicodeError, json.JSONDecodeError):
            issues.append("cleanup did not complete")
        else:
            issues.extend(
                cleanup_evidence_issues(
                    run_dir,
                    closeout_record,
                    label="closeout",
                    closeout_record=True,
                )
            )
            if control.get("cleanup_complete") is not True:
                issues.append("control cleanup state is incomplete")
    if list(run_dir.glob("attempt-*/workspace")):
        issues.append("workspace remains after closeout")
    for path in run_dir.rglob("*"):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            for marker in RAW_SENSITIVE_MARKERS:
                if marker in text:
                    issues.append(f"sensitive marker retained in {path.relative_to(run_dir)}")
    return sorted(set(issues))


def cleanup_existing(run_dir: Path) -> dict[str, Any]:
    try:
        control = read_json(run_dir / "control.json")
        run_id = validate_cleanup_run_identity(run_dir, control)
    except (OSError, json.JSONDecodeError, PolicyDenied, TypeError) as exc:
        return {
            "cleanup_complete": False,
            "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
            "compose_cleanup": [],
            "deepagents_cleanup_complete": False,
            "refused": True,
            "reason": f"cleanup identity validation failed: {type(exc).__name__}",
        }
    scenario_name = control.get("scenario")
    scenarios = read_json(FIXTURES / "scenarios.json")
    if not isinstance(scenario_name, str) or scenario_name not in scenarios:
        return {
            "cleanup_complete": False,
            "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
            "compose_cleanup": [],
            "deepagents_cleanup_complete": False,
            "refused": True,
            "reason": "cleanup scenario state is invalid",
        }
    scenario = scenarios[scenario_name]
    attempts = control.get("attempts")
    if not isinstance(attempts, int) or not 0 <= attempts <= MAX_SEMANTIC_ATTEMPTS:
        return {
            "cleanup_complete": False,
            "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
            "compose_cleanup": [],
            "deepagents_cleanup_complete": False,
            "refused": True,
            "reason": "cleanup attempt state is invalid",
        }
    try:
        candidate_container_intent_records(run_dir, run_id, attempts)
    except PolicyDenied as exc:
        return {
            "cleanup_complete": False,
            "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
            "compose_cleanup": [],
            "candidate_container_cleanup": {"complete": False, "results": []},
            "deepagents_cleanup_complete": False,
            "refused": True,
            "reason": f"candidate container cleanup intent validation failed: {exc}",
        }
    records: list[dict[str, Any]] = []
    intents: dict[int, dict[str, Any]] = {}
    for intent_path in sorted(run_dir.glob("attempt-*-compose-intent.json")):
        match = re.fullmatch(r"attempt-([1-5])-compose-intent\.json", intent_path.name)
        if match is None:
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": "cleanup intent artifact name is invalid",
            }
        attempt = int(match.group(1))
        if attempt > attempts:
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": "cleanup intent attempt exceeds controller state",
            }
        try:
            intent = validate_compose_cleanup_intent(
                read_json(intent_path),
                run_id=run_id,
                attempt=attempt,
                scenario_name=scenario_name,
                scenario=scenario,
            )
        except (OSError, json.JSONDecodeError, PolicyDenied, TypeError) as exc:
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": f"cleanup intent validation failed: {type(exc).__name__}",
            }
        intents[attempt] = intent
        records.append(
            {
                "run_id": run_id,
                "attempt": attempt,
                "project": intent["project"],
                "workspace": str(FIXTURES / "repository"),
                "scenario": scenario_name,
            }
        )
    for result_path in sorted(run_dir.glob("attempt-*-result.json")):
        match = re.fullmatch(r"attempt-([1-5])-result\.json", result_path.name)
        if match is None:
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": "cleanup result artifact name is invalid",
            }
        attempt = int(match.group(1))
        if attempt > attempts:
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": "cleanup result attempt exceeds controller state",
            }
        try:
            result = read_json(result_path)
        except (OSError, json.JSONDecodeError):
            return {
                "cleanup_complete": False,
                "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                "compose_cleanup": [],
                "deepagents_cleanup_complete": False,
                "refused": True,
                "reason": "cleanup result artifact is malformed",
            }
        project = result.get("test", {}).get("compose_project")
        if project:
            expected_project = compose_project_name(run_id, attempt)
            if project != expected_project:
                return {
                    "cleanup_complete": False,
                    "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                    "compose_cleanup": [],
                    "deepagents_cleanup_complete": False,
                    "refused": True,
                    "reason": "cleanup Compose project does not match controller derivation",
                }
            if attempt not in intents:
                return {
                    "cleanup_complete": False,
                    "workspace_cleanup": {"complete": False, "removed": [], "failures": []},
                    "compose_cleanup": [],
                    "deepagents_cleanup_complete": False,
                    "refused": True,
                    "reason": "cleanup result is missing its controller intent",
                }
    cleanup = closeout(run_dir, control, records)
    mock_notify(run_dir, control)
    try:
        finalize_artifact_manifest(run_dir)
        manifest_issues = verify_artifact_manifest(run_dir)
        if manifest_issues:
            raise PolicyDenied("; ".join(manifest_issues))
    except Exception as exc:
        draft_existed = (run_dir / "mock-github.json").exists()
        try:
            (run_dir / "mock-github.json").unlink(missing_ok=True)
        except OSError:
            pass
        control["state"] = "ARTIFACT_FAILED"
        control["outcome"] = "ARTIFACT_FAILED"
        control["failure_reason"] = redact_local_paths(
            f"retained artifact finalization failed during cleanup recovery: "
            f"{type(exc).__name__}: {exc}",
            [run_dir, run_dir.parent],
        )
        write_json(run_dir / "control.json", control)
        append_event(run_dir, "ARTIFACT_FAILED", reason=control["failure_reason"])
        if draft_existed:
            append_event(run_dir, "MOCK_REVOKED", reason="artifact finalization failed")
        cleanup = closeout(run_dir, control, records)
        mock_notify(run_dir, control)
        append_event(run_dir, "MOCK_NOTIFIED", outcome=control["outcome"])
        try:
            finalize_artifact_manifest(run_dir)
            if verify_artifact_manifest(run_dir):
                (run_dir / ARTIFACT_MANIFEST_NAME).unlink(missing_ok=True)
        except Exception:
            try:
                (run_dir / ARTIFACT_MANIFEST_NAME).unlink(missing_ok=True)
            except OSError:
                pass
    return cleanup


def preflight(
    with_docker: bool,
    require_deepagents: bool = False,
    deepagents_python: str = sys.executable,
    deepagents_provider: str | None = None,
    deepagents_language: str = DEEPAGENTS_DEFAULT_SDK_LANGUAGE,
    deepagents_node: str = "node",
    scenario_name: str | None = None,
) -> dict[str, Any]:
    problems = []
    if deepagents_language not in SUPPORTED_DEEPAGENTS_LANGUAGES:
        problems.append("unsupported Deep Agents SDK language")
    if Path.cwd().resolve() != PACKAGE_ROOT:
        problems.append("run from the package root through scripts/run-local.sh")
    sensitive = sensitive_environment_names()
    if sensitive:
        problems.append(f"sensitive environment names are present: {', '.join(sensitive)}")
    for binary in ("git", "python3"):
        if not shutil.which(binary):
            problems.append(f"missing required command: {binary}")
    deepagents_version = "unavailable"
    runtime_executable = "unavailable"
    if deepagents_language == "python":
        runtime_python = shutil.which(deepagents_python)
        if require_deepagents and runtime_python is None:
            problems.append("Deep Agents runtime Python is not executable")
        elif runtime_python is not None:
            runtime_executable = str(Path(runtime_python).absolute())
            result = command(
                [
                    runtime_python,
                    "-c",
                    "from importlib.metadata import version; print(version('deepagents'))",
                ],
                cwd=PACKAGE_ROOT,
                timeout=20,
            )
            if result.returncode == 0:
                deepagents_version = result.stdout.strip()
            elif require_deepagents:
                problems.append("Deep Agents SDK is not installed in the selected runtime")
    elif deepagents_language == "typescript":
        runtime_node = shutil.which(deepagents_node)
        if require_deepagents:
            try:
                runtime_executable, worker = qualified_deepagents_typescript_runtime(
                    deepagents_node
                )
            except ValueError as exc:
                problems.append(str(exc))
            else:
                result = command(
                    [runtime_executable, str(worker), "--runtime-info"],
                    cwd=PACKAGE_ROOT,
                    timeout=20,
                )
                try:
                    runtime_info = json.loads(result.stdout)
                except (TypeError, json.JSONDecodeError):
                    runtime_info = None
                if (
                    result.returncode == 0
                    and isinstance(runtime_info, dict)
                    and runtime_info.get("sdk_language") == "typescript"
                    and runtime_info.get("node_version") == DEEPAGENTS_TYPESCRIPT_NODE_VERSION
                ):
                    deepagents_version = str(runtime_info.get("runtime_version", "unavailable"))
                else:
                    problems.append("TypeScript Deep Agents runtime inspection failed")
        elif runtime_node is not None:
            runtime_executable = str(Path(runtime_node).absolute())
    if (
        require_deepagents
        and deepagents_language in SUPPORTED_DEEPAGENTS_LANGUAGES
        and deepagents_version != DEEPAGENTS_SDK_VERSIONS[deepagents_language]
    ):
        problems.append(
            "Deep Agents SDK "
            f"{DEEPAGENTS_SDK_VERSIONS[deepagents_language]} is required for "
            f"{deepagents_language}; found {deepagents_version}"
        )
    provider_configuration = None
    if deepagents_provider is not None:
        provider_configuration = deepagents_provider_configuration(deepagents_provider)
        if provider_configuration["missing_environment_names"]:
            problems.append(
                "missing required environment for "
                f"{deepagents_provider}: "
                + ", ".join(provider_configuration["missing_environment_names"])
            )
    docker_status = "required for controller-owned candidate tests"
    if not shutil.which("docker"):
        problems.append("missing required command: docker")
    else:
        result = command(
            ["docker", "info", "--format", "{{.ServerVersion}}|{{.Architecture}}"],
            cwd=PACKAGE_ROOT,
            timeout=20,
        )
        docker_status = result.stdout.strip()
        if result.returncode != 0:
            problems.append("Docker daemon is not ready")
        else:
            image_result = command(
                [
                    "docker",
                    "image",
                    "inspect",
                    "--format",
                    "{{.Id}}|{{.Architecture}}",
                    CANDIDATE_TEST_IMAGE,
                ],
                cwd=PACKAGE_ROOT,
                timeout=20,
            )
            if image_result.returncode != 0:
                problems.append(
                    "pinned candidate test image is unavailable; run "
                    "./scripts/bootstrap-pinned-images.sh sandbox"
                )
        if with_docker:
            if scenario_name is None:
                problems.append("--with-docker requires --scenario with a service-stack contract")
            else:
                scenarios = read_json(FIXTURES / "scenarios.json")
                scenario = scenarios.get(scenario_name)
                if not isinstance(scenario, dict):
                    problems.append(f"unknown scenario: {scenario_name}")
                else:
                    try:
                        problems.extend(
                            service_stack_environment_problems(
                                scenario,
                                scenario_repository(scenario),
                                f"daiw-preflight-{scenario_name}",
                            )
                        )
                    except PolicyDenied as exc:
                        problems.append(str(exc))
    return {
        "ok": not problems,
        "package_root": str(PACKAGE_ROOT),
        "deepagents": deepagents_version,
        "deepagents_language": deepagents_language,
        "deepagents_runtime_executable": runtime_executable,
        "model_provider": provider_configuration,
        "docker": docker_status,
        "sensitive_environment_names": sensitive,
        "problems": problems,
    }


def qualified_deepagents_runtime(value: str) -> str:
    """Require real-model CLI runs to use the rebuilt repository-local runtime."""
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = PACKAGE_ROOT / candidate
    candidate = Path(os.path.abspath(candidate))
    expected = PACKAGE_ROOT / ".deepagents-runtime" / "bin" / "python"
    runtime_root = PACKAGE_ROOT / ".deepagents-runtime"
    if runtime_root.is_symlink() or candidate != expected or not candidate.is_file():
        raise ValueError(
            "real-model runs require .deepagents-runtime/bin/python from "
            "scripts/install-deepagents-runtime.sh"
        )
    return str(candidate)


def qualified_deepagents_typescript_runtime(value: str) -> tuple[str, Path]:
    """Require TypeScript runs to use the exact rebuilt local runtime."""
    runtime_node = shutil.which(value)
    if runtime_node is None:
        raise ValueError("TypeScript Deep Agents runs require an executable Node runtime")
    runtime_node_path = str(Path(runtime_node).absolute())
    version_result = command(
        [runtime_node_path, "--version"],
        cwd=PACKAGE_ROOT,
        timeout=20,
    )
    actual_node_version = version_result.stdout.strip().removeprefix("v")
    if version_result.returncode != 0 or actual_node_version != DEEPAGENTS_TYPESCRIPT_NODE_VERSION:
        raise ValueError(
            "TypeScript Deep Agents runs require Node "
            f"{DEEPAGENTS_TYPESCRIPT_NODE_VERSION}; found {actual_node_version or 'unavailable'}"
        )
    runtime_root = DEEPAGENTS_TYPESCRIPT_RUNTIME_ROOT
    worker = DEEPAGENTS_TYPESCRIPT_INSTALLED_WORKER
    manifest_path = DEEPAGENTS_TYPESCRIPT_RUNTIME_MANIFEST
    if (
        runtime_root.is_symlink()
        or not runtime_root.is_dir()
        or worker.is_symlink()
        or not worker.is_file()
        or manifest_path.is_symlink()
        or not manifest_path.is_file()
    ):
        raise ValueError(
            "TypeScript runs require .deepagents-typescript-runtime from "
            "scripts/install-deepagents-typescript-runtime.sh"
        )
    try:
        manifest = read_json(manifest_path)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("TypeScript runtime manifest is invalid") from exc
    expected = {
        "schema_version": 1,
        "sdk_language": "typescript",
        "node_version": DEEPAGENTS_TYPESCRIPT_NODE_VERSION,
        "runtime_version": DEEPAGENTS_SDK_VERSIONS["typescript"],
        "worker_source_sha256": hashlib.sha256(
            DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE.read_bytes()
        ).hexdigest(),
        "package_lock_sha256": hashlib.sha256(
            DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK.read_bytes()
        ).hexdigest(),
        "worker_sha256": DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256,
    }
    if manifest != expected:
        raise ValueError("TypeScript runtime manifest does not match trusted repository inputs")
    if hashlib.sha256(worker.read_bytes()).hexdigest() != DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256:
        raise ValueError("TypeScript runtime worker build digest is invalid")
    return runtime_node_path, worker


def dump_policy() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "policy_source": str(WORKFLOW_POLICY_PATH),
        "package_root": str(PACKAGE_ROOT),
        "repository": {
            "id": EXPECTED_REPOSITORY,
            "allowed_services": list(ALLOWED_SERVICES),
            "allowed_environments": list(ALLOWED_ENVIRONMENTS),
            "allowed_patch_prefixes": list(ALLOWED_PATCH_PREFIXES),
        },
        "evidence": {
            "maximum_window_minutes": MAX_EVIDENCE_WINDOW_MINUTES,
            "maximum_log_records": MAX_LOG_RECORDS,
            "maximum_database_rows": MAX_DATABASE_ROWS,
            "allowed_database_views": list(ALLOWED_DATABASE_VIEWS),
            "connector_policy": "bounded-redacted-broker-output-only",
        },
        "validation": {
            "required_test_argv": list(DEEPAGENTS_REQUIRED_TEST_ARGV),
            "required_test": DEEPAGENTS_REQUIRED_TEST,
            "candidate_code_execution": "network-disabled-pinned-docker-sandbox",
            "clean_reapply_required": True,
        },
        "deepagents": {
            "default_sdk_language": DEEPAGENTS_DEFAULT_SDK_LANGUAGE,
            "runtimes": {
                "python": {
                    "sdk_version": DEEPAGENTS_SDK_VERSIONS["python"],
                    "worker": DEEPAGENTS_WORKER.relative_to(PACKAGE_ROOT).as_posix(),
                },
                "typescript": {
                    "sdk_version": DEEPAGENTS_SDK_VERSIONS["typescript"],
                    "node_version": DEEPAGENTS_TYPESCRIPT_NODE_VERSION,
                    "worker_source": DEEPAGENTS_TYPESCRIPT_WORKER_SOURCE.relative_to(
                        PACKAGE_ROOT
                    ).as_posix(),
                    "package_lock": DEEPAGENTS_TYPESCRIPT_PACKAGE_LOCK.relative_to(
                        PACKAGE_ROOT
                    ).as_posix(),
                    "worker_build_sha256": DEEPAGENTS_TYPESCRIPT_WORKER_BUILD_SHA256,
                },
            },
            "allowed_filesystem_tools": list(DEEPAGENTS_ALLOWED_FILESYSTEM_TOOLS),
            "maximum_attempt_seconds": int(MAX_DEEPAGENTS_ATTEMPT_SECONDS),
            "shell": False,
            "subagents": False,
            "memory": False,
            "checkpointer": False,
            "store": False,
            "langsmith_tracing": False,
            "proposal_authority": "reporting-only",
        },
        "limits": {
            "hard_maximum_attempts": MAX_SEMANTIC_ATTEMPTS,
            "hard_maximum_remediation_seconds": int(MAX_REMEDIATION_SECONDS),
            "maximum_patch_bytes": MAX_DEEPAGENTS_PATCH_BYTES,
            "maximum_changed_paths": MAX_DEEPAGENTS_CHANGED_PATHS,
        },
        "delivery": {
            "mode": "draft-artifacts-only",
            "merge": False,
            "deployment": False,
            "incident_state_mutation": False,
        },
        "safety_modes": {
            "current": "synthetic-draft",
            "available_pattern": [
                "synthetic",
                "dry-run",
                "shadow-readonly",
                "live-evidence-readonly",
                "draft-pr-only",
            ],
        },
        "authority_boundary": "ai-proposes-controller-decides",
    }


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    subcommands = root.add_subparsers(dest="command", required=True)

    preflight_parser = subcommands.add_parser("preflight")
    preflight_parser.add_argument("--with-docker", action="store_true")
    preflight_parser.add_argument(
        "--scenario",
        choices=tuple(read_json(FIXTURES / "scenarios.json")),
    )
    preflight_parser.add_argument("--require-deepagents", action="store_true")
    preflight_parser.add_argument(
        "--deepagents-language",
        choices=SUPPORTED_DEEPAGENTS_LANGUAGES,
        default=DEEPAGENTS_DEFAULT_SDK_LANGUAGE,
    )
    preflight_parser.add_argument("--deepagents-python", default=sys.executable)
    preflight_parser.add_argument("--deepagents-node", default="node")
    preflight_parser.add_argument("--deepagents-provider", choices=SUPPORTED_DEEPAGENTS_PROVIDERS)

    run_parser = subcommands.add_parser("run")
    run_parser.add_argument(
        "--scenario",
        choices=tuple(read_json(FIXTURES / "scenarios.json")),
        default="retry-success",
    )
    run_parser.add_argument("--with-docker", action="store_true")
    run_parser.add_argument(
        "--independent-diagnosis",
        action="store_true",
        help="derive a candidate without supplied diagnosis or edit-plan artifacts",
    )
    run_parser.add_argument("--budget-seconds", type=float, default=MAX_REMEDIATION_SECONDS)
    run_parser.add_argument("--max-attempts", type=int, default=MAX_SEMANTIC_ATTEMPTS)
    run_parser.add_argument(
        "--candidate-provider",
        choices=("fixture", "deepagents"),
        default="fixture",
    )
    run_parser.add_argument(
        "--deepagents-provider",
        choices=SUPPORTED_DEEPAGENTS_PROVIDERS,
        help="model adapter to use for an opt-in Deep Agents run",
    )
    run_parser.add_argument(
        "--deepagents-model",
        help="provider model identifier; Ollama tag separators are supported",
    )
    run_parser.add_argument(
        "--deepagents-language",
        choices=SUPPORTED_DEEPAGENTS_LANGUAGES,
        default=DEEPAGENTS_DEFAULT_SDK_LANGUAGE,
    )
    run_parser.add_argument("--deepagents-python", default=sys.executable)
    run_parser.add_argument("--deepagents-node", default="node")
    run_parser.add_argument("--deepagents-max-turns", type=int, default=20)

    verify_parser = subcommands.add_parser("verify")
    verify_target = verify_parser.add_mutually_exclusive_group(required=True)
    verify_target.add_argument("--latest", action="store_true")
    verify_target.add_argument("--run-dir", type=Path)

    cleanup_parser = subcommands.add_parser("cleanup")
    cleanup_target = cleanup_parser.add_mutually_exclusive_group(required=True)
    cleanup_target.add_argument("--latest", action="store_true")
    cleanup_target.add_argument("--run-dir", type=Path)

    subcommands.add_parser("dump-policy")
    subcommands.add_parser("test")
    return root


def main() -> int:
    args = parser().parse_args()
    if args.command == "preflight":
        result = preflight(
            args.with_docker,
            args.require_deepagents,
            args.deepagents_python,
            args.deepagents_provider,
            args.deepagents_language,
            args.deepagents_node,
            args.scenario,
        )
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["ok"] else 1
    if args.command == "run":
        candidate_provider: CandidateProvider | None = None
        if args.candidate_provider == "deepagents":
            if not args.deepagents_provider or not args.deepagents_model:
                print(
                    "--deepagents-provider and --deepagents-model are required "
                    "for a Deep Agents run",
                    file=sys.stderr,
                )
                return 2
            provider_configuration = deepagents_provider_configuration(args.deepagents_provider)
            if provider_configuration["missing_environment_names"]:
                print(
                    "missing required environment for "
                    f"{args.deepagents_provider}: "
                    + ", ".join(provider_configuration["missing_environment_names"]),
                    file=sys.stderr,
                )
                return 2
            try:
                provider_options: dict[str, Any] = {
                    "provider": args.deepagents_provider,
                    "model": args.deepagents_model,
                    "sdk_language": args.deepagents_language,
                    "max_turns": args.deepagents_max_turns,
                }
                if args.deepagents_language == "python":
                    provider_options["runtime_python"] = qualified_deepagents_runtime(
                        args.deepagents_python
                    )
                else:
                    runtime_node, worker = qualified_deepagents_typescript_runtime(
                        args.deepagents_node
                    )
                    provider_options["runtime_node"] = runtime_node
                    provider_options["typescript_worker"] = worker
                candidate_provider = DeepAgentsCandidateProvider(**provider_options)
            except ValueError as exc:
                print(str(exc), file=sys.stderr)
                return 2
        run_dir, control = run_flow(
            args.scenario,
            with_docker=args.with_docker,
            independent_diagnosis=args.independent_diagnosis,
            budget_seconds=args.budget_seconds,
            max_attempts=args.max_attempts,
            candidate_provider=candidate_provider,
        )
        print(
            json.dumps(
                {
                    "run_dir": str(run_dir),
                    "outcome": control["outcome"],
                    "attempts": control["attempts"],
                },
                indent=2,
            )
        )
        return 0
    if args.command == "verify":
        run_dir = latest_run() if args.latest else args.run_dir.resolve()
        issues = verify_run(run_dir)
        print(json.dumps({"run_dir": str(run_dir), "ok": not issues, "issues": issues}, indent=2))
        return 0 if not issues else 1
    if args.command == "cleanup":
        run_dir = latest_run() if args.latest else args.run_dir.resolve()
        result = cleanup_existing(run_dir)
        print(json.dumps({"run_dir": str(run_dir), **result}, indent=2, sort_keys=True))
        return 0 if result["cleanup_complete"] else 1
    if args.command == "dump-policy":
        print(json.dumps(dump_policy(), indent=2, sort_keys=True))
        return 0
    if args.command == "test":
        suite = unittest.defaultTestLoader.discover(str(PACKAGE_ROOT / "tests"))
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        return 0 if result.wasSuccessful() else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
