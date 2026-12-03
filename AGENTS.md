# AGENTS.md — Coding Agent Onboarding Guide

This document provides essential information for coding agents working on the
arcjet-py repository for the first time.

**Last verified:** 2026-08-13

## Repository overview

**Project**: Arcjet Python SDK
**Purpose**: Security SDK for Python applications providing bot detection, rate
limiting, email validation, Shield WAF, and attack protection for Flask,
FastAPI, and other Python web frameworks.
**Language**: Python 3.11+
**Package manager**: uv

## Quick start

### Environment setup

1. **Python version**: 3.11+ (see `.python-version`)
2. **Install uv** (if not already installed):
   ```bash
   pip install uv
   ```
3. **Install [just](https://just.systems)** (the command runner), if not
   already installed:
   ```bash
   uv tool install rust-just
   ```
4. **Install dependencies**:
   ```bash
   just install
   ```
   This creates a virtual environment in `.venv` and installs all dependencies
   from `uv.lock`.

### Development workflow

Common tasks are wrapped in the `justfile`. Run `just --list` to see every
recipe:

```bash
just pre-commit  # Format, run all checks, then the full test suite
just check       # All lint + type + API-break checks
just format      # Auto-fix imports and format code
just test        # All tests (unit + integration + analyze, with coverage)
just bench       # Run benchmarks
```

Anything not covered by a recipe should be prefixed with `uv run`.

## Build, test, and lint commands

### Testing

Run all tests with a single command:

```bash
uv run pytest
```

This runs both unit tests (in `tests/unit/`) and integration tests (in
`tests/fastapi/`, `tests/flask/`, etc.) together.

**Test organization**: Tests use pytest fixtures for protobuf mocking, allowing
all tests to run together without cross-contamination. See
`tests/TESTING_PATTERNS.md` for detailed testing conventions.

**Async tests**: There is no async pytest plugin configured — no
`pytest-asyncio`, and `anyio` is present only as a transitive dependency, not
enabled as a plugin. An `async def test_*` function therefore **fails** with
"async def functions are not natively supported". Test async behavior from a
plain `def test_*` that calls `asyncio.run(...)`. Every test in `tests/` follows
this; the two `async def test_*` examples in `tests/TESTING_PATTERNS.md` are
imported boilerplate that does not reflect this repository — do not copy them.

**Guard test doubles**: `tests/guard_doubles.py` holds the shared
`StubGuardClient`, decision builders, and `reset_sequence_context`. pytest puts
`tests/` on `sys.path`, so import it flat (`from guard_doubles import ...`).
Prefer these over hand-rolled stubs.

**Coverage**: Both test suites enforce an 80% minimum coverage threshold
(`fail_under = 80` in `pyproject.toml`). Generated code (protobuf and witgen
output) is excluded from coverage via `[tool.coverage.run] omit`.

WASM binding tests are in `tests/analyze/` and run as part of the main test suite.

### Linting, formatting, and type checking

```bash
uv run ruff check --select I --fix  # Sort imports
uv run ruff format                  # Format code
uv run ruff check                   # Lint
uv run ty check                     # ty type checker
uv run pyright                      # Pyright type checker
```

Pyright is gating: it exits non-zero and fails `just check`.

`ty` exits non-zero on an error, which fails `just check`, but exits 0 on
warnings, so a new warning passes the gate. The baseline is exactly one
warning, an `unused-type-ignore-comment` at
`src/arcjet/_analyze/_imports.py:36`. Read the warnings themselves, not only
the count: "Found 1 diagnostic" can hide a new warning that replaced the
baseline one.

Some test files are excluded from type checking (see `[tool.pyright]` and
`[tool.ty.src]` in `pyproject.toml`).

Suppression comments:
- `# type: ignore[error-code]` — Recognized by both pyright and ty.
- `# pyright: ignore[rule]` — Pyright-specific.
- `# ty: ignore[rule]` — ty-specific.

### API breaking change detection

```bash
uv run griffe check arcjet -s src --against origin/main
```

PRs with breaking changes must be labeled with `breaking` label to be merged.

**IMPORTANT**: Always run this check before committing changes. Breaking changes
must be avoided unless absolutely necessary. Whenever there is a breaking
change, existing code must not break — we must maintain backward compatibility
and provide clear migration paths. This can be docs, deprecation warnings, and
keeping the existing API surface intact with internal changes.

## Code organization

### Source structure

- `src/arcjet/` — Main SDK package. Public API in `__init__.py`, client in
  `_client.py`, rules in `_rules.py`, local WASM evaluation in `_local.py`.
  Protobuf code in `proto/` is **generated — do not edit**.
- `src/arcjet/guard/` — Arcjet Guard: protection for code paths with no HTTP
  request (agent tool calls, workers, MCP handlers). Public API in
  `__init__.py`. Framework-agnostic core; `_checkpoint.py` is the single
  evaluation engine that every Guard surface delegates to, so behavior changes
  belong there rather than in a per-framework wrapper.
- `src/arcjet/guard/langchain/` — Optional LangChain integration, the only part
  of the tree that imports LangChain. `_tool.py` (`guard_tool`) and
  `_callbacks.py` (the capture handlers) need only `langchain-core`;
  `_middleware.py` needs the full `langchain` package and LangGraph, so
  `__init__.py` resolves its two names lazily rather than importing it. See the
  package docstring for the correlation-ID resolution contract.
- Guard adapters for other agent frameworks, one package each. No adapter
  imports another; import isolation is under "Optional dependency extras".
  Each package's `__init__.py` docstring states its contract (deny shape,
  correlation sources, what it never wraps), with detail in its private
  modules. Read it before changing the adapter.
  - `src/arcjet/guard/crewai/` — CrewAI. There is no `crewai` extra; the
    module imports CrewAI lazily and enforces `>=1.15.3` in `_import.py`.
    Two invariants the tests pin, both fail-open if broken: only the wrapped
    *copy* carries the `_arcjet_guarded` brand (branding the original makes
    the hook skip an unguarded tool), and re-entrancy is tracked per tool
    instance (a global flag skips a guarded tool called from inside another
    one).
  - `src/arcjet/guard/openai_agents/` — OpenAI Agents (`arcjet[openai-agents]`).
  - `src/arcjet/guard/claude_agent_sdk/` — Claude Agent SDK
    (`arcjet[claude-agent-sdk]`).
  - `src/arcjet/guard/claude_managed_agents/` — Claude Managed Agents
    (`arcjet[claude-managed-agents]`), not the Claude Agent SDK. Do not export
    `guard_tool`, `guard_hooks`, or `guard_inbound`.
  - `src/arcjet/guard/strands_agents/` — Strands Agents (`arcjet[strands-agents]`).
  - `src/arcjet/guard/google_adk/` — Google ADK (`arcjet[google-adk]`). Not
    JS `@arcjet/guard/google-adk/v2`.
- `src/arcjet/_analyze/` — WASM component integration with typed Python bindings.
  See `docs/WITGEN.md` for binding generation and
  `docs/WASMTIME.md` for wasmtime-py details.
- `tools/witgen/` — WIT-to-Python code generator (configured by `witgen.toml`).
- `tests/` — Unit tests (`tests/unit/`), integration tests
  (`tests/integration/`, `tests/fastapi/`, `tests/flask/`), WASM binding tests
  (`tests/analyze/`), and benchmarks (`tests/benchmarks/`). See
  `tests/TESTING_PATTERNS.md`.
- `examples/` — Standalone runnable examples, each with its own
  `pyproject.toml` and lockfile. **Excluded from every root gate**: named in
  `[tool.ruff] exclude` and `[tool.ty.src] exclude`, and outside pyright's
  `include` and coverage's `--cov` target. `just check` and `just test` prove
  nothing about `examples/`; run an example's own project to verify it.
  An SDK behaviour change must also sweep the examples' READMEs, comments and
  route branches, and their `verify.py` scenarios, which build decisions by hand
  (`_failed_open()`, `_deny()`) and keep passing in the old shape.

### Optional dependency extras

Framework integrations are optional extras in `pyproject.toml`. Two are
deliberately kept apart and **must not be merged**:

- `langchain` → `langchain-core` only. Enough for `guard_tool`.
- `langchain-agents` → the full `langchain` package, which hard-depends on
  LangGraph. Required only for agent middleware.
- `openai-agents` → `openai-agents>=0.19.0,<1`. Enough for
  `arcjet.guard.openai_agents`. No chromadb. Like CrewAI, it is in no
  dependency group so `uv.lock` does not pull its transitive tree into every
  `uv sync`; install it ad hoc for integration tests — see CONTRIBUTING.
- `claude-agent-sdk` → `claude-agent-sdk>=0.2.127,<1`. Enough for
  `arcjet.guard.claude_agent_sdk`. No chromadb. Same lockfile policy as
  openai-agents. The floor is 0.2.127 (0.2.83 was mcp CVE + timeout
  fail-close; 0.2.127 includes that and the background-task PreToolUse
  stdin fix). Verified on 0.2.148.
- `claude-managed-agents` → `anthropic>=0.92.0,<2`. Enough for
  `arcjet.guard.claude_managed_agents`. No chromadb. Same lockfile
  policy as openai-agents. The floor is 0.92.0 (first
  `client.beta.agents` / `sessions` / `environments`). This is not the
  Claude Agent SDK extra.
- `strands-agents` → `strands-agents>=1.11.0,<2`. Enough for
  `arcjet.guard.strands_agents`. No chromadb (the default extra set
  does not pull it). Same lockfile policy as openai-agents. The floor
  is 1.11.0 — the first 1.x with `BeforeToolCallEvent.cancel_tool`
  (1.10.0 does not have it). Verified on 1.54.0.
- `google-adk` → `google-adk>=2.0.0,<3`. Enough for
  `arcjet.guard.google_adk`. No chromadb. Same lockfile policy as
  openai-agents. The floor is 2.0.0 — the first 2.x whose Runner
  `BasePlugin.before_tool_callback` skips the tool with a returned
  dict. Verified on 2.0.0. This is not the JS
  `@arcjet/guard/google-adk/v2` extra.
There is deliberately **no `crewai` extra and no CrewAI dependency group**.
`crewai` hard-depends on `chromadb~=1.1.0`, and chromadb 1.0.0–1.5.9 all carry
an unpatched critical RCE (CVE-2026-45829). No fixed version exists and
crewai's `~=1.1.0` pin could not reach one, so declaring it would put an
unpatchable critical CVE in every `arcjet[crewai]` install and in `uv.lock`.
`arcjet.guard.crewai` imports CrewAI lazily and enforces its own floor
(`>=1.15.3`) in `_import.py`. Install it ad hoc to run the integration suite —
see CONTRIBUTING.

Folding the second into the first would push LangGraph onto every `guard_tool`
user. Both LangChain extras are in the `dev` group so tests can exercise either
surface, which means a test passing locally does not prove the extra it needs
is correct — check the import against the extra that ships it.

Nothing outside `src/arcjet/guard/langchain/` may import LangChain. Using
Arcjet Guard must never require LangChain to be installed. Nothing outside
`src/arcjet/guard/crewai/` may import CrewAI. Nothing outside
`src/arcjet/guard/openai_agents/` may import the OpenAI Agents SDK
(`agents`). Nothing outside `src/arcjet/guard/claude_agent_sdk/` may
import the Claude Agent SDK (`claude_agent_sdk`). Nothing outside
`src/arcjet/guard/claude_managed_agents/` may import the Anthropic SDK
(`anthropic`). `claude_managed_agents` must not import
`arcjet.guard.claude_agent_sdk`. Nothing outside
`src/arcjet/guard/strands_agents/` may import Strands Agents (`strands`).
Nothing outside `src/arcjet/guard/google_adk/` may import Google ADK
(`google.adk`).

## Coding conventions

### Python style

1. **Future imports**: Always use `from __future__ import annotations`.

2. **Python version**: >=3.11. Python 3.11 features such as
   `typing.Self` and `ExceptionGroup` are supported; do not use 3.12+ features.

3. **Type hints**: Fully type-annotated codebase.
   - Use modern type syntax (e.g., `list[str]` not `List[str]`).

4. **Dataclasses**: Prefer `@dataclass(frozen=True, slots=True)` for immutable
   data structures.

5. **Enums**: Use `str, Enum` pattern for string enums:
   ```python
   class Mode(str, Enum):
       DRY_RUN = "DRY_RUN"
       LIVE = "LIVE"
   ```

6. **Private modules**: Prefix with underscore (e.g., `_enums.py`,
   `_logging.py`) for internal-only modules.

### Framework support

The SDK is **framework-agnostic** with explicit support for ASGI (Starlette,
FastAPI), Flask/Werkzeug, and Django. The `src/arcjet/_context.py` module
provides `coerce_request_context()` to convert framework requests to a common
`RequestContext` type.

Note the name collision: `src/arcjet/guard/_context.py` is unrelated. It holds
Guard's ambient correlation context (`arcjet_sequence` and the `ContextVar` it
sets), not request coercion.

### Environment variables

- `ARCJET_KEY` — API key (passed to `arcjet()` or `arcjet_sync()`)
- `ARCJET_ENV` — Set to `"development"` for development mode
- `ARCJET_LOG_LEVEL` — Log level (`debug`, `info`, `warning`, `error`)
- `ARCJET_BASE_URL` — Override Decide API endpoint
- `FLY_APP_NAME` — Automatically detected; uses internal Fly.io Arcjet API URL

## WASM component integration

### SDK integration

Local WASM evaluation is wired into the main SDK at `src/arcjet/_local.py`:

- **Lazy singleton:** `_get_component()` loads the WASM binary once, latches on
  permanent errors, retries on transient errors. Protected by `_component_lock`.
- **Bot detection:** `evaluate_bot_locally()` runs `detect-bot` and returns a
  proto `RuleResult`.
- **Email validation:** `evaluate_email_locally()` runs `is-valid-email` and
  maps blocked reasons to proto `EmailType` values.
- **Client integration:** `_run_local_rules()` in `client.py` runs bot/email
  rules locally before the remote Decide API call; short-circuits on DENY in
  LIVE mode.
- **Reporting:** Fire-and-forget `ReportRequest` sent on local DENY so
  decisions appear in the Arcjet dashboard.

### Thread safety

`AnalyzeComponentBase` uses a per-instance `threading.Lock` around `_call()`.
The lock provides defensive safety at negligible cost (WASM calls are 1–5ms).
`AnalyzeComponent` (in `_overrides.py`) extends this with per-call callback
swapping under the same lock, and wraps construction, calls, and `close()` in
`wasmtime_section()` so wasmtime-py's process-global function slab cannot be
re-entered by a `__del__` finalizer (arcjet-py#154).

For detailed wasmtime-py reference (linker setup, type mapping, known bugs),
see [docs/WASMTIME.md](docs/WASMTIME.md).

## Key design patterns

### 1. Dual client pattern

- `arcjet()` / `Arcjet` — Async client for FastAPI, async frameworks
- `arcjet_sync()` / `ArcjetSync` — Sync client for Flask, Django

### 2. Decision-based API

The `.protect()` method returns a `Decision` object with:
- `decision.is_denied()` — Simple allow/deny check
- `decision.reason_v2` — Detailed reason for the decision
- `decision.ip` — IP analysis helpers (`.is_vpn()`, `.is_hosting()`, etc.)
- `decision.results` — Per-rule results

Guard's `Decision` (`arcjet.guard`) is a different type with no `is_denied()`:
test `decision.conclusion == "DENY"`. Since 1.7.0 a required check with no result
is a `DENY` with reason `"ERROR"`, and `has_failed_open()` is `False` for it, since
it is `True` only for an `ALLOW`.

## Known limitations

- **Local evaluation timing not captured:** Remote Decide logs timing metrics;
  local decisions do not.
- **No caching of local decisions:** Remote decisions use `DecisionCache`;
  local DENY decisions bypass it entirely.
- **WASM binary sync:** The `.component.wasm` file is copied from
  `arcjet/arcjet-analyze` manually. After updating, regenerate bindings with
  `uv run python -m tools.witgen`.

## Summary checklist for new changes

Before submitting a PR:
- [ ] Run `just pre-commit`, which formats the code, runs all lint, type, and
      API-break checks, then runs all tests
- [ ] Add `breaking` label if introducing intentional API breaking changes
- [ ] Ensure all new code is fully type-annotated and follows coding conventions
- [ ] Add new tests to aim for 80%+ coverage (current threshold)
