from __future__ import annotations

from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Union

import asyncio
import difflib
import re
import time
import uuid
import secrets
import string
import hashlib
from datetime import datetime, timezone

import httpx
import tomllib

from .http_client import GuardedClient, send_request, without_secrets
from .safety import RateLimiter, TargetGuard, blocked_by_limits
from urllib.parse import quote_plus
from tomllib import TOMLDecodeError

_TEMPLATE_RE = re.compile(r"{([^}]+)}")

class FlowNotFound(Exception):
    """Raised when a named flow cannot be found."""
    pass

class FlowInvalid(ValueError):
    """Raised when a flow cannot be run exactly as written."""
    pass

@dataclass
class FlowStep:
    name: str
    method: str
    url: str
    body_template: Optional[str] = None
    capture_cookies: bool = False
    expect_status: Optional[Union[int, List[int]]] = None

    headers: Optional[Dict[str, str]] = None

    # Assertions (v0.3)
    max_latency_ms: Optional[float] = None
    body_must_contain: Optional[str] = None
    body_must_not_contain: Optional[str] = None
    stop_on_fail: bool = False

    # Variables / extractors (v0.3.1 / v0.3.3)
    extract_regex: Optional[str] = None     # regex-based extractor (body)
    extract_json: Optional[str] = None      # JSON path extractor, e.g. "data.items[0].token"
    extract_header: Optional[str] = None    # header extractor, e.g. "Set-Cookie"
    store_as: Optional[str] = None
    require_extracted: bool = False

    # Header assertions (v0.3.4)
    header_must_exist: Optional[List[str]] = None        # e.g. ["Content-Type", "ETag"]
    header_must_contain: Optional[Dict[str, str]] = None # e.g. { "Content-Type" = "application/json" }
    header_must_equal: Optional[Dict[str, str]] = None   # e.g. { "X-Env" = "dev" }

    # JSON assertions (v0.3.4)
    json_must_exist: Optional[List[str]] = None          # e.g. ["data.id", "data.user.email"]
    json_must_equal: Optional[Dict[str, str]] = None     # e.g. { "completed" = "false" }
    json_must_contain: Optional[Dict[str, str]] = None   # e.g. { "title" = "delectus" }

    # Cookie extractors / assertions (v0.3.4)
    extract_cookie: Optional[str] = None          # cookie name, e.g. "sessionid"
    cookie_strategy: Optional[str] = None         # "first" | "last" | "all" (default "last")

    cookie_must_exist: Optional[List[str]] = None
    cookie_must_equal: Optional[Dict[str, str]] = None
    cookie_must_contain: Optional[Dict[str, str]] = None

    # Redirect + retries (v0.3.5)
    follow_redirects: Optional[bool] = None  # None = default (True)

    retry_count: int = 0
    retry_backoff_ms: int = 250
    retry_on_status: Optional[List[int]] = None  # e.g. [429, 500, 502, 503, 504]
    retry_on_timeout: bool = True

@dataclass
class Flow:
    name: str
    description: str
    steps: List[FlowStep]
    origin: Optional[Path] = None
    warnings: List[str] = field(default_factory=list)


def _load_toml_or_die(file_path: Path) -> dict:
    text = file_path.read_text(encoding="utf-8")
    try:
        return tomllib.loads(text)
    except TOMLDecodeError as e:
        # e.lineno / e.colno are 1-based
        line_no = getattr(e, "lineno", None)
        col_no = getattr(e, "colno", None)

        snippet = ""
        if isinstance(line_no, int) and line_no > 0:
            lines = text.splitlines()
            if 1 <= line_no <= len(lines):
                bad_line = lines[line_no - 1]
                caret_col = max((col_no or 1) - 1, 0)
                caret = " " * caret_col + "^"
                snippet = f"\n\n{line_no}:{col_no or 1}: {bad_line}\n{' ' * (len(str(line_no)) + 2)}{caret}"

        raise ValueError(
            f"[CATE] Invalid TOML in {file_path}: {e}{snippet}"
        ) from e


def _merge_flows(path: Path | None) -> tuple[Dict[str, Any], Dict[str, Path], List[str], List[str]]:
    """Read the flows file and any sibling flows/*.toml. Returns (flows, where each came from, warnings, errors)."""
    path = Path("flows.toml") if path is None else Path(path)
    if not path.exists():
        raise FileNotFoundError(f"No flows file found at {path!s}")

    combined: Dict[str, Any] = {}
    origins: Dict[str, Path] = {}
    warnings: List[str] = []
    errors: List[str] = []

    flows_dir = path.parent / "flows"
    for file in [path, *(sorted(flows_dir.glob("*.toml")) if flows_dir.is_dir() else [])]:
        section = _load_toml_or_die(file).get("flows", {})
        if not isinstance(section, dict):
            errors.append(f"{file}: missing [flows] table or it is not a table.")
            continue
        for name, cfg in section.items():
            if origins.get(name) == path:
                # The file the operator named is the one that runs.
                warnings.append(f"Flow '{name}' in {file} is ignored: {path} defines it too.")
                continue
            if name in combined:
                warnings.append(f"Flow '{name}' overridden: {origins[name]} -> {file}")
            combined[name] = cfg
            origins[name] = file

    return combined, origins, warnings, errors


def load_flows(path: Path | None = None) -> Dict[str, Flow]:
    """
    Load all flows from a TOML file, plus any additional TOML files
    in a sibling `flows/` directory.

    Precedence on name collisions:
      - A flow in the main file (flows.toml) always wins
      - Between files in flows/*.toml, the last one in name order wins

    Expected shape in each TOML file:

        [flows.my-flow]
        description = "..."
        steps = ["login", "dashboard"]

        [flows.my-flow.login]
        method = "POST"
        url = "https://example.com/login"
        body_template = "user=admin&pass={password}"
        capture_cookies = true

        [flows.my-flow.dashboard]
        method = "GET"
        url = "https://example.com/dashboard"
        expect_status = 200

    Flows with missing or broken steps are left out here. load_flow and lint_flows report them.
    """
    return _build_flows(_merge_flows(path)[0])


def _build_flows(combined_flows: Dict[str, Any]) -> Dict[str, Flow]:
    flows: Dict[str, Flow] = {}

    # 4) Build Flow / FlowStep objects from the merged flows dict
    for flow_name, cfg in combined_flows.items():
        if not isinstance(cfg, dict):
            continue

        description = cfg.get("description", "")
        steps_order = cfg.get("steps", [])
        if not isinstance(steps_order, list) or not steps_order:
            # Require explicit step order
            continue

        flow_defaults: Dict[str, Any] = {}
        for k in DEFAULT_KEYS:
            if k in cfg:
                flow_defaults[k] = cfg.get(k)

        # Gather step definitions from nested tables
        step_defs: Dict[str, Any] = {}
        for key, value in cfg.items():
            if isinstance(value, dict) and key not in ("steps", "description"):
                step_defs[key] = value

        steps: List[FlowStep] = []
        for step_name in steps_order:
            raw_step = step_defs.get(step_name)
            if not isinstance(raw_step, dict):
                continue

            # Merge flow-level defaults into this step (step overrides)
            step_cfg: Dict[str, Any] = dict(flow_defaults)
            step_cfg.update(raw_step)

            method = str(step_cfg.get("method", "GET")).upper()
            url = str(step_cfg.get("url", ""))
            if not url:
                continue

            raw_headers = step_cfg.get("headers")
            headers: Optional[Dict[str, str]] = None
            if isinstance(raw_headers, dict):
                headers = {str(k): str(v) for k, v in raw_headers.items()}

            raw_header_must_exist = step_cfg.get("header_must_exist")
            header_must_exist: Optional[List[str]] = None
            if isinstance(raw_header_must_exist, str):
                header_must_exist = [raw_header_must_exist]
            elif isinstance(raw_header_must_exist, list):
                header_must_exist = [str(h) for h in raw_header_must_exist]

            raw_header_must_contain = step_cfg.get("header_must_contain")
            header_must_contain: Optional[Dict[str, str]] = None
            if isinstance(raw_header_must_contain, dict):
                header_must_contain = {str(k): str(v) for k, v in raw_header_must_contain.items()}

            raw_header_must_equal = step_cfg.get("header_must_equal")
            header_must_equal: Optional[Dict[str, str]] = None
            if isinstance(raw_header_must_equal, dict):
                header_must_equal = {str(k): str(v) for k, v in raw_header_must_equal.items()}

            raw_json_must_exist = step_cfg.get("json_must_exist")
            json_must_exist: Optional[List[str]] = None
            if isinstance(raw_json_must_exist, str):
                json_must_exist = [raw_json_must_exist]
            elif isinstance(raw_json_must_exist, list):
                json_must_exist = [str(p) for p in raw_json_must_exist]

            raw_json_must_equal = step_cfg.get("json_must_equal")
            json_must_equal: Optional[Dict[str, str]] = None
            if isinstance(raw_json_must_equal, dict):
                json_must_equal = {str(k): str(v) for k, v in raw_json_must_equal.items()}

            raw_json_must_contain = step_cfg.get("json_must_contain")
            json_must_contain: Optional[Dict[str, str]] = None
            if isinstance(raw_json_must_contain, dict):
                json_must_contain = {str(k): str(v) for k, v in raw_json_must_contain.items()}

            follow_redirects = step_cfg.get("follow_redirects")

            retry_count = step_cfg.get("retry_count", 0)
            retry_backoff_ms = step_cfg.get("retry_backoff_ms", 250)

            raw_retry_on_status = step_cfg.get("retry_on_status")
            retry_on_status: Optional[List[int]] = None
            if isinstance(raw_retry_on_status, int):
                retry_on_status = [int(raw_retry_on_status)]
            elif isinstance(raw_retry_on_status, list):
                out: List[int] = []
                for x in raw_retry_on_status:
                    try:
                        out.append(int(x))
                    except Exception:
                        pass
                retry_on_status = out or None

            retry_on_timeout = bool(step_cfg.get("retry_on_timeout", True))

            extract_cookie = step_cfg.get("extract_cookie")
            cookie_strategy = step_cfg.get("cookie_strategy")

            raw_cookie_must_exist = step_cfg.get("cookie_must_exist")
            cookie_must_exist: Optional[List[str]] = None
            if isinstance(raw_cookie_must_exist, str):
                cookie_must_exist = [raw_cookie_must_exist]
            elif isinstance(raw_cookie_must_exist, list):
                cookie_must_exist = [str(x) for x in raw_cookie_must_exist]

            raw_cookie_must_equal = step_cfg.get("cookie_must_equal")
            cookie_must_equal: Optional[Dict[str, str]] = None
            if isinstance(raw_cookie_must_equal, dict):
                cookie_must_equal = {str(k): str(v) for k, v in raw_cookie_must_equal.items()}

            raw_cookie_must_contain = step_cfg.get("cookie_must_contain")
            cookie_must_contain: Optional[Dict[str, str]] = None
            if isinstance(raw_cookie_must_contain, dict):
                cookie_must_contain = {str(k): str(v) for k, v in raw_cookie_must_contain.items()}

            raw_status = step_cfg.get("expect_status")

            if isinstance(raw_status, list):
                expect_status = [int(s) for s in raw_status if isinstance(s, int)]
                if not expect_status:
                    expect_status = None
            elif isinstance(raw_status, int):
                expect_status = raw_status
            else:
                expect_status = None


            step = FlowStep(
                name=step_name,
                method=method,
                url=url,
                body_template=step_cfg.get("body_template"),
                capture_cookies=bool(step_cfg.get("capture_cookies", False)),
                expect_status=expect_status,
                headers=headers,
                max_latency_ms=step_cfg.get("max_latency_ms"),
                body_must_contain=step_cfg.get("body_must_contain"),
                body_must_not_contain=step_cfg.get("body_must_not_contain"),
                stop_on_fail=bool(step_cfg.get("stop_on_fail", False)),
                extract_regex=step_cfg.get("extract_regex"),
                extract_json=step_cfg.get("extract_json"),
                extract_header=step_cfg.get("extract_header"),
                store_as=step_cfg.get("store_as"),
                require_extracted=bool(step_cfg.get("require_extracted", False)),
                header_must_exist=header_must_exist,
                header_must_contain=header_must_contain,
                header_must_equal=header_must_equal,
                json_must_exist=json_must_exist,
                json_must_equal=json_must_equal,
                json_must_contain=json_must_contain,
                extract_cookie=extract_cookie,
                cookie_strategy=cookie_strategy,
                cookie_must_exist=cookie_must_exist,
                cookie_must_equal=cookie_must_equal,
                cookie_must_contain=cookie_must_contain,
                follow_redirects=follow_redirects,
                retry_count=int(retry_count or 0),
                retry_backoff_ms=int(retry_backoff_ms),
                retry_on_status=retry_on_status,
                retry_on_timeout=retry_on_timeout,
            )

            steps.append(step)


        if steps:
            flows[flow_name] = Flow(
                name=flow_name,
                description=description,
                steps=steps,
            )

    return flows



def load_flow(name: str, path: Path | None = None) -> Flow:
    """Load one flow exactly as written. Raises FlowInvalid instead of skipping a broken step."""
    combined, origins, warnings, _ = _merge_flows(path)
    if name not in combined:
        raise FlowNotFound(f"Flow '{name}' not found in {path or 'flows.toml'}")
    _, errors = _check_flow(name, combined[name], origins[name])
    if errors:
        raise FlowInvalid("\n  - ".join([f"Flow '{name}' has errors and was not run:", *errors]))
    flow = _build_flows({name: combined[name]})[name]
    flow.origin = origins[name]
    flow.warnings = [w for w in warnings if w.startswith(f"Flow '{name}' ")]
    return flow


def lint_flows(path: Path | None = None) -> tuple[dict[str, Flow], list[str], list[str]]:
    """
    Returns: (flows, warnings, errors)
      - warnings: name collisions and steps that are never used
      - errors: structural/type issues and unknown settings that should fail lint
    """
    combined, origins, warnings, errors = _merge_flows(path)
    if not combined and not errors:
        warnings.append("No flows found.")
    for name, cfg in combined.items():
        flow_warnings, flow_errors = _check_flow(name, cfg, origins[name])
        warnings += flow_warnings
        errors += flow_errors
    return ({} if errors else _build_flows(combined)), warnings, errors


# Settings a flow can set once for all its steps
DEFAULT_KEYS = {"follow_redirects", "retry_count", "retry_backoff_ms", "retry_on_status", "retry_on_timeout"}
STEP_KEYS = {f.name for f in fields(FlowStep)} - {"name"}

MAX_RETRIES = 10
MAX_BACKOFF_MS = 60_000


def _is_int(x: Any) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _is_strings(x: Any) -> bool:
    return isinstance(x, str) or (isinstance(x, list) and all(isinstance(i, str) for i in x))


def _is_ints(x: Any) -> bool:
    return _is_int(x) or (isinstance(x, list) and bool(x) and all(_is_int(i) for i in x))


# What each setting must look like: (settings, test, description)
_STEP_RULES = [
    (("url",), lambda v: isinstance(v, str) and bool(v.strip()), "a non-empty string"),
    (("method", "body_template", "body_must_contain", "body_must_not_contain", "extract_regex", "extract_json",
      "extract_header", "extract_cookie", "store_as"), lambda v: isinstance(v, str), "a string"),
    (("capture_cookies", "stop_on_fail", "require_extracted", "follow_redirects", "retry_on_timeout"),
     lambda v: isinstance(v, bool), "true or false"),
    (("expect_status", "retry_on_status"), _is_ints, "an int or a non-empty list of ints"),
    (("retry_count",), lambda v: _is_int(v) and 0 <= v <= MAX_RETRIES, f"an int from 0 to {MAX_RETRIES}"),
    (("retry_backoff_ms",), lambda v: _is_int(v) and 0 <= v <= MAX_BACKOFF_MS, f"an int from 0 to {MAX_BACKOFF_MS}"),
    (("max_latency_ms",), lambda v: _is_int(v) or isinstance(v, float), "a number"),
    (("cookie_strategy",), lambda v: v in ("first", "last", "all"), '"first", "last" or "all"'),
    (("header_must_exist", "json_must_exist", "cookie_must_exist"), _is_strings, "a string or a list of strings"),
    (("headers", "header_must_equal", "header_must_contain", "json_must_equal", "json_must_contain",
      "cookie_must_equal", "cookie_must_contain"), lambda v: isinstance(v, dict), "a table"),
]


def _unknown(where: str, key: str, known: Iterable[str]) -> str:
    close = difflib.get_close_matches(key, sorted(known), n=1)
    return f"{where}.{key} is not a known setting." + (f" Did you mean {close[0]}?" if close else "")


def _check_settings(where: str, cfg: Dict[str, Any], known: Set[str]) -> List[str]:
    errors = [_unknown(where, key, known) for key in cfg if key not in known]
    for keys, valid, description in _STEP_RULES:
        errors += [f"{where}.{key} must be {description}." for key in keys
                   if key in cfg and key in known and not valid(cfg[key])]
    return errors


def _check_flow(name: str, cfg: Any, origin: Path) -> tuple[List[str], List[str]]:
    """Returns (warnings, errors) for one flow, without sending anything."""
    where = f"{origin}: flows.{name}"
    if not isinstance(cfg, dict):
        return [], [f"{where} must be a table."]

    tables = {k: v for k, v in cfg.items() if isinstance(v, dict)}
    settings = {k: v for k, v in cfg.items() if k not in tables and k not in ("steps", "description")}
    errors = _check_settings(where, settings, DEFAULT_KEYS)

    order = cfg.get("steps")
    if not isinstance(order, list) or not order or not all(isinstance(s, str) and s.strip() for s in order):
        return [], errors + [f"{where}.steps must be a non-empty list of step names."]
    if len(set(order)) != len(order):
        errors.append(f"{where}.steps contains duplicate step names.")

    for step in dict.fromkeys(order):
        if step not in tables:
            errors.append(f"{where} references step '{step}' but no table [flows.{name}.{step}] exists.")
            continue
        if "url" not in tables[step]:
            errors.append(f"{where}.{step}.url is required.")
        errors += _check_settings(f"{where}.{step}", tables[step], STEP_KEYS)

    warnings = [f"{where}.{k} is never used: it is not listed in steps." for k in tables if k not in order]
    return warnings, errors


def _apply_template_functions(template: str, vars: Dict[str, Any]) -> str:
    """
    Expand placeholders like:

      {var}
      {upper(var)}
      {lower(var)}
      {strip(var)}
      {urlencode(var)}

    and also function-only helpers that do *not* depend on vars:

      {uuid()}           -> random UUID4 string
      {timestamp()}      -> current UTC ISO8601 timestamp
      {random(8)}        -> random 8-char alphanumeric string
    """

    def _repl(match: re.Match) -> str:
        expr = match.group(1).strip()

        # --- 0.3.2: function-only helpers (no vars) -------------------------
        # {uuid()}
        if expr == "uuid()":
            return str(uuid.uuid4())

        # {timestamp()}
        if expr == "timestamp()":
            return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        # {random(8)} or {random()} (default length 8)
        m_random = re.fullmatch(r"random\(\s*(\d*)\s*\)", expr)
        if m_random:
            length_str = m_random.group(1)
            try:
                length = int(length_str) if length_str else 8
            except ValueError:
                length = 8

            # sanity clamp
            length = max(1, min(length, 256))
            alphabet = string.ascii_letters + string.digits
            return "".join(secrets.choice(alphabet) for _ in range(length))

        # --- Existing {var} / {func(var)} behavior --------------------------
        func_name: Optional[str] = None
        var_name = expr

        # func(var) form, e.g. urlencode(marker)
        if "(" in expr and expr.endswith(")"):
            func_name, inner = expr.split("(", 1)
            func_name = func_name.strip()
            var_name = inner[:-1].strip()  # drop closing ")"

        # Lookup variable
        if var_name not in vars:
            # Unknown var → leave placeholder as-is
            return match.group(0)

        value = str(vars[var_name])

        # No function → simple substitution
        if not func_name:
            return value

        # Apply supported functions
        if func_name == "urlencode":
            return quote_plus(value)
        if func_name == "upper":
            return value.upper()
        if func_name == "lower":
            return value.lower()
        if func_name == "strip":
            return value.strip()

        # Unknown function → just use raw value
        return value

    try:
        return _TEMPLATE_RE.sub(_repl, template)
    except Exception:
        # Best effort – on any parsing error, return the original
        return template


def _template_vars(template: str) -> Set[str]:
    """Names of the variables a template uses: {a} and {upper(a)} both use a."""
    names = set()
    for expr in _TEMPLATE_RE.findall(template):
        if "(" in expr:
            expr = expr.split("(", 1)[1].rstrip().removesuffix(")")
        names.add(expr.strip())
    return names


def guard_for_flow(flow: Flow, initial_vars: Optional[Dict[str, Any]], allow_hosts: Iterable[str] = ()) -> TargetGuard:
    """Allow the hosts in the flow as the operator wrote it, before anything is captured from a response."""
    return TargetGuard([_apply_template_functions(s.url, dict(initial_vars or {})) for s in flow.steps], allow_hosts)


def _host_is_named(guard: TargetGuard, url: str) -> bool:
    try:
        return guard.is_named(httpx.URL(url))
    except httpx.InvalidURL:
        return False  # it cannot be sent either


async def _run_flow_async(
    flow: Flow,
    timeout: float = 10.0,
    max_rps: float = 2.0,
    stop_on_first_failure: bool = False,
    ignore_step_stop_flags: bool = False,
    initial_vars: Optional[Dict[str, Any]] = None,
    mode: str = "normal",
    allow_hosts: Iterable[str] = (),
) -> List[Dict[str, Any]]:



    """
    Execute a Flow with a shared cookie jar and simple variable store.

    Returns a list of dicts, one per step, shaped roughly like:

        {
            "step": "login",
            "method": "POST",
            "url": "https://example.com/login.php",
            "status_code": 200,
            "ok": True,
            "elapsed_ms": 347.2,
            "bytes": 2512,
            "error": None,
            "assertions": {
                "status_ok": True,
                "latency_ok": True,
                "body_contains_ok": True,
                "body_not_contains_ok": True,
                "extracted_ok": True,
            },
            "extracted_var": "marker",
            "extracted_value": "About",
        }
    """
    state: Dict[str, Any] = {
        "cookies": httpx.Cookies(),
        # Seed with any CLI / external vars; copy to avoid mutating caller dict
        "vars": dict(initial_vars or {}),
    }

    mode_name = (mode or "").strip().lower()
    is_recon = (mode_name == "recon")

    results: List[Dict[str, Any]] = []

    limiter = RateLimiter(max_rps)
    guard = guard_for_flow(flow, initial_vars, allow_hosts)

    async with GuardedClient(
        guard=guard,
        limiter=limiter,
        timeout=timeout,
        cookies=state["cookies"],
    ) as client:

        captured: Set[str] = set()  # variables whose value came from a response

        for step in flow.steps:
            await limiter.wait()

            method = step.method
            url_template = step.url
            body_template = step.body_template

            # Variable interpolation helper with template functions
            # Supported patterns:
            #   {marker}
            #   {lower(marker)}
            #   {upper(marker)}
            #   {strip(marker)}
            #   {urlencode(marker)}
            # and function-only helpers:
            #   {uuid()}
            #   {timestamp()}
            #   {random(8)}
            def interpolate(template: Optional[str]) -> Optional[str]:
                if template is None:
                    return None
                return _apply_template_functions(template, state["vars"])


            url = interpolate(url_template) or url_template
            data = interpolate(body_template)

            # A host built only from the operator's own values ({random(8)}.example.test) is theirs to choose.
            if not _template_vars(url_template) & captured:
                guard.name(url)

            # per-step headers with interpolation
            headers: Optional[Dict[str, str]] = None
            if step.headers:
                headers = {
                    key: interpolate(value) or value
                    for key, value in step.headers.items()
                }

            # A response chose this host, so it does not get the operator's credentials.
            if headers and not _host_is_named(guard, url):
                headers = without_secrets(headers)

            headers_dict: Dict[str, str] = {}

            # Recon always has a predictable shape (even if mode != recon)
            recon_meta: Dict[str, Any] = {
                "redirect_chain": [],
                "fingerprint_headers": {},
                "body_sha256": None,
            }


            started = time.perf_counter()
            waited = 0.0
            attempts = 0
            try:
                # Per-step override: default True (browser-like)
                if step.follow_redirects is None:
                    # Default behavior stays "browser-like" unless recon mode is on
                    step_follow = False if is_recon else True
                else:
                    step_follow = bool(step.follow_redirects)


                # Retry settings
                retry_count = int(getattr(step, "retry_count", 0) or 0)
                backoff_ms = step.retry_backoff_ms
                retry_on_status = getattr(step, "retry_on_status", None) or [429, 500, 502, 503, 504]
                retry_on_timeout = bool(getattr(step, "retry_on_timeout", True))
                # Recon mode should be non-amplifying: no retries
                # if is_recon:
                #     retry_count = 0

                resp = None
                last_exc: Optional[Exception] = None

                for attempt in range(retry_count + 1):
                    attempts = attempt + 1
                    if attempt:
                        waited += await limiter.wait()
                    try:
                        resp = await send_request(
                            client,
                            method=method,
                            url=url,
                            headers=headers,
                            data=data,
                            timeout=timeout,
                            follow_redirects=step_follow,
                        )
                        waited += resp.extensions["cate_waited"]

                        # Retry on selected status codes (transient)
                        if resp.status_code in retry_on_status and attempt < retry_count:
                            sleep_s = (backoff_ms * (2 ** attempt)) / 1000.0
                            await asyncio.sleep(sleep_s)
                            continue

                        # Otherwise accept this response
                        break

                    except (httpx.ReadTimeout, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.TimeoutException) as exc:
                        last_exc = exc
                        if retry_on_timeout and attempt < retry_count:
                            sleep_s = (backoff_ms * (2 ** attempt)) / 1000.0
                            await asyncio.sleep(sleep_s)
                            continue
                        raise

                if resp is None:
                    # Should be unreachable, but keep it safe
                    if last_exc:
                        raise last_exc
                    raise RuntimeError("request failed without response")


                # Time spent waiting for a rate-limit slot is ours, not the target's.
                elapsed_ms = (time.perf_counter() - started - waited) * 1000.0
                status = resp.status_code
                size = len(resp.content)
                body_text: Optional[str] = None  # lazy
                headers_dict: Dict[str, str] = dict(resp.headers)
                mode_meta: Dict[str, Any] = {}

                is_auth_pressure = (mode_name == "auth-pressure")

                if is_auth_pressure:
                    # Keep it simple + deterministic: classify auth outcomes
                    auth_state = "ok"
                    if status in (401,):
                        auth_state = "unauthorized"
                    elif status in (403,):
                        auth_state = "forbidden"
                    elif status in (429,):
                        auth_state = "rate_limited"
                    elif status >= 500:
                        auth_state = "server_error"

                    # Optional lockout signal detection (only if body already loaded OR it's small)
                    lockout_hit = False
                    lockout_markers = [
                        "too many attempts",
                        "account locked",
                        "locked out",
                        "try again later",
                        "rate limit",
                        "captcha",
                    ]

                    # load body only if we need it and it isn't huge
                    try:
                        if body_text is None and len(resp.content or b"") <= 200_000:
                            body_text = resp.text
                        if body_text:
                            low = body_text.lower()
                            lockout_hit = any(m in low for m in lockout_markers)
                    except Exception:
                        pass

                    mode_meta["auth_state"] = auth_state
                    mode_meta["lockout_signal"] = lockout_hit
                    mode_meta["status_class"] = f"{status//100}xx"

                
                ok = True
                error_msg_parts: List[str] = []
                assertions: Dict[str, bool] = {}

                blocked_host = resp.extensions.get("cate_blocked_redirect")
                if blocked_host:
                    ok = False
                    assertions["redirect_allowed_ok"] = False
                    if blocked_by_limits(blocked_host):
                        error_msg_parts.append(
                            f"redirect to {blocked_host} was not followed because that host is not in the "
                            "allowed hosts of the limits file"
                        )
                    else:
                        error_msg_parts.append(
                            f"redirect to {blocked_host} was not followed because that host is not part of this run; "
                            f"set follow_redirects = false to expect it, or add --allow-host {blocked_host} "
                            "if you are authorized to test it"
                        )

                # Status assertion
                if step.expect_status is not None:
                    expected = step.expect_status
                    if isinstance(expected, list):
                        status_ok = status in expected
                    else:
                        status_ok = status == expected

                    assertions["status_ok"] = status_ok

                    if not status_ok:
                        ok = False
                        exp = expected if isinstance(expected, list) else [expected]
                        error_msg_parts.append(f"expected status in {exp}, got {status}")


                # Latency assertion
                if step.max_latency_ms is not None:
                    if elapsed_ms <= step.max_latency_ms:
                        assertions["latency_ok"] = True
                    else:
                        assertions["latency_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            f"latency {elapsed_ms:.1f} ms > max {step.max_latency_ms:.1f} ms"
                        )

                # Body content assertions (load body lazily)
                if step.body_must_contain is not None or step.body_must_not_contain is not None:
                    body_text = resp.text

                if step.body_must_contain is not None:
                    if step.body_must_contain in (body_text or ""):
                        assertions["body_contains_ok"] = True
                    else:
                        assertions["body_contains_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            f"body does not contain {step.body_must_contain!r}"
                        )

                if step.body_must_not_contain is not None:
                    if step.body_must_not_contain in (body_text or ""):
                        assertions["body_not_contains_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            f"body contains forbidden {step.body_must_not_contain!r}"
                        )
                    else:
                        assertions["body_not_contains_ok"] = True

                # Header assertions
                if step.header_must_exist:
                    missing: List[str] = []
                    for name in step.header_must_exist:
                        target = str(name).lower()
                        found = any(h.lower() == target for h in headers_dict.keys())
                        if not found:
                            missing.append(str(name))

                    if missing:
                        assertions["headers_exist_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            f"missing required header(s): {', '.join(missing)}"
                        )
                    else:
                        assertions["headers_exist_ok"] = True

                if step.header_must_contain:
                    bad_contains: List[str] = []
                    for name, expected in step.header_must_contain.items():
                        target = name.lower()
                        value = None
                        for hk, hv in headers_dict.items():
                            if hk.lower() == target:
                                value = hv
                                break

                        if value is None or str(expected) not in str(value):
                            bad_contains.append(f"{name!r} !~ {expected!r}")

                    if bad_contains:
                        assertions["headers_contain_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            "header content mismatch: " + ", ".join(bad_contains)
                        )
                    else:
                        assertions["headers_contain_ok"] = True

                if step.header_must_equal:
                    bad_equal: List[str] = []
                    for name, expected in step.header_must_equal.items():
                        target = name.lower()
                        value = None
                        for hk, hv in headers_dict.items():
                            if hk.lower() == target:
                                value = hv
                                break

                        if value is None:
                            bad_equal.append(f"{name!r} missing for equality check")
                        elif str(value) != str(expected):
                            bad_equal.append(
                                f"{name!r} = {value!r} != expected {expected!r}"
                            )

                    if bad_equal:
                        assertions["headers_equal_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            "header equality mismatch: " + ", ".join(bad_equal)
                        )
                    else:
                        assertions["headers_equal_ok"] = True

                # Cookie assertions (checks current cookie jar state)
                if step.cookie_must_exist:
                    missing: List[str] = []
                    for name in step.cookie_must_exist:
                        if client.cookies.get(str(name)) is None:
                            missing.append(str(name))
                    if missing:
                        assertions["cookies_exist_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            f"missing required cookie(s): {', '.join(missing)}"
                        )
                    else:
                        assertions["cookies_exist_ok"] = True

                if step.cookie_must_contain:
                    bad: List[str] = []
                    for name, expected in step.cookie_must_contain.items():
                        val = client.cookies.get(str(name))
                        if val is None or str(expected) not in str(val):
                            bad.append(f"{name!r} !~ {expected!r}")
                    if bad:
                        assertions["cookies_contain_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            "cookie content mismatch: " + ", ".join(bad)
                        )
                    else:
                        assertions["cookies_contain_ok"] = True

                if step.cookie_must_equal:
                    bad: List[str] = []
                    for name, expected in step.cookie_must_equal.items():
                        val = client.cookies.get(str(name))
                        if val is None:
                            bad.append(f"{name!r} missing for equality check")
                        elif str(val) != str(expected):
                            bad.append(f"{name!r} = {val!r} != expected {expected!r}")
                    if bad:
                        assertions["cookies_equal_ok"] = False
                        ok = False
                        error_msg_parts.append(
                            "cookie equality mismatch: " + ", ".join(bad)
                        )
                    else:
                        assertions["cookies_equal_ok"] = True



                # Extractor / variable assertion
                extracted_var = None
                extracted_value = None

                # --- JSON helpers (used by JSON assertions and extract_json) ---
                json_obj: Any = None
                json_parsed: bool = False
                json_parse_error: Optional[str] = None

                def _ensure_json_loaded() -> Optional[Any]:
                    nonlocal json_obj, json_parsed, json_parse_error, body_text
                    if json_parsed:
                        return json_obj
                    if body_text is None:
                        body_text = resp.text
                    try:
                        json_obj = resp.json()
                        json_parse_error = None
                    except Exception as exc:
                        json_obj = None
                        json_parse_error = str(exc)
                    json_parsed = True
                    return json_obj

                def _extract_json_path(obj: Any, path: str) -> Any:
                    """
                    Simple dotted path with optional [index], e.g.:
                      "id"
                      "data.token"
                      "items[0].id"
                      "outer.inner[2].value"
                    """
                    current = obj
                    for segment in path.split("."):
                        if not isinstance(current, (dict, list)):
                            return None

                        # Match "key" or "key[0]"
                        m_seg = re.match(r"^([^\[\]]+)(\[(\d+)\])?$", segment)
                        if not m_seg:
                            return None

                        key = m_seg.group(1)
                        idx_str = m_seg.group(3)

                        if isinstance(current, dict):
                            if key not in current:
                                return None
                            current = current[key]
                        else:
                            # trying to use a dict-style key on a list
                            return None

                        if idx_str is not None:
                            if not isinstance(current, list):
                                return None
                            idx = int(idx_str)
                            if idx < 0 or idx >= len(current):
                                return None
                            current = current[idx]

                    return current

                # --- JSON assertions (optional) ---
                needs_json_assertions = (
                    (step.json_must_exist and len(step.json_must_exist) > 0)
                    or (step.json_must_equal and len(step.json_must_equal) > 0)
                    or (step.json_must_contain and len(step.json_must_contain) > 0)
                )

                if needs_json_assertions:
                    obj = _ensure_json_loaded()
                    if obj is None:
                        assertions["json_ok"] = False
                        ok = False
                        msg = "failed to parse JSON body for JSON assertions"
                        if json_parse_error:
                            msg += f" ({json_parse_error})"
                        error_msg_parts.append(msg)
                    else:
                        json_errors: List[str] = []

                        # Existence checks
                        if step.json_must_exist:
                            for path in step.json_must_exist:
                                val = _extract_json_path(obj, path)
                                if val is None:
                                    # add top-level key hint if we can
                                    extra = ""
                                    if isinstance(obj, dict):
                                        keys = list(obj.keys())
                                        if keys:
                                            top_keys = ", ".join(repr(k) for k in keys[:8])
                                            extra = f" (top-level keys: {top_keys})"
                                    json_errors.append(
                                        f"missing JSON path {path!r}{extra}"
                                    )
                        
                        # Equality checks
                        if step.json_must_equal:
                            for path, expected in step.json_must_equal.items():
                                val = _extract_json_path(obj, path)
                                if val is None:
                                    json_errors.append(
                                        f"JSON path {path!r} not found for equality check"
                                    )
                                else:
                                    if str(val) != str(expected):
                                        json_errors.append(
                                            f"JSON path {path!r} = {val!r} != expected {expected!r}"
                                        )

                        # Contains checks (substring)
                        if step.json_must_contain:
                            for path, expected in step.json_must_contain.items():
                                val = _extract_json_path(obj, path)
                                if val is None:
                                    json_errors.append(
                                        f"JSON path {path!r} not found for contain check"
                                    )
                                else:
                                    if str(expected) not in str(val):
                                        json_errors.append(
                                            f"JSON path {path!r} value {val!r} does not contain {expected!r}"
                                        )

                        if json_errors:
                            assertions["json_ok"] = False
                            ok = False
                            error_msg_parts.append(
                                "JSON assertion failures: " + "; ".join(json_errors)
                            )
                        else:
                            assertions["json_ok"] = True

                # --- Extractors (JSON > regex > header) ---

                # Prefer JSON extractor if configured
                if step.extract_json and step.store_as:
                    obj = _ensure_json_loaded()
                    if obj is None:
                        assertions["extracted_ok"] = False
                        if step.require_extracted:
                            ok = False
                            msg = (
                                f"failed to parse JSON body for extract_json path "
                                f"{step.extract_json!r}"
                            )
                            if json_parse_error:
                                msg += f" ({json_parse_error})"
                            error_msg_parts.append(msg)
                    else:
                        extracted = _extract_json_path(obj, step.extract_json)
                        if extracted is not None:
                            extracted_value = extracted
                            extracted_var = step.store_as
                            state["vars"][step.store_as] = extracted_value
                            assertions["extracted_ok"] = True
                        else:
                            assertions["extracted_ok"] = False
                            if step.require_extracted:
                                ok = False
                                extra = ""
                                if isinstance(obj, dict):
                                    keys = list(obj.keys())
                                    if keys:
                                        top_keys = ", ".join(repr(k) for k in keys[:8])
                                        extra = f" (top-level keys: {top_keys})"
                                error_msg_parts.append(
                                    f"failed to extract '{step.store_as}' from JSON path "
                                    f"{step.extract_json!r}{extra}"
                                )

                # Fallback: regex extractor (only if no extract_json)
                elif step.extract_regex and step.store_as:
                    if body_text is None:
                        body_text = resp.text
                    m = re.search(step.extract_regex, body_text, flags=re.DOTALL)
                    if m:
                        extracted_value = m.group(1) if m.groups() else m.group(0)
                        extracted_var = step.store_as
                        state["vars"][step.store_as] = extracted_value
                        assertions["extracted_ok"] = True
                    else:
                        assertions["extracted_ok"] = False
                        if step.require_extracted:
                            ok = False
                            error_msg_parts.append(
                                f"failed to extract '{step.store_as}' with regex {step.extract_regex!r}"
                            )

                # Fallback: header extractor (only if no JSON/regex extractor)
                elif step.extract_header and step.store_as:
                    target_name = step.extract_header.lower()
                    header_value = None
                    for hk, hv in headers_dict.items():
                        if hk.lower() == target_name:
                            header_value = hv
                            break

                    if header_value is not None:
                        extracted_value = header_value
                        extracted_var = step.store_as
                        state["vars"][step.store_as] = extracted_value
                        assertions["extracted_ok"] = True
                    else:
                        assertions["extracted_ok"] = False
                        if step.require_extracted:
                            ok = False
                            error_msg_parts.append(
                                f"failed to extract header '{step.extract_header}' into '{step.store_as}'"
                            )

                # Fallback: cookie extractor (only if no JSON/regex/header extractor)
                elif step.extract_cookie and step.store_as:
                    cookie_name = str(step.extract_cookie)
                    strategy = (step.cookie_strategy or "last").strip().lower()

                    # Pull matching Set-Cookie headers
                    values: List[str] = []
                    try:
                        set_cookie_headers = resp.headers.get_list("set-cookie")
                    except Exception:
                        set_cookie_headers = []

                    for raw_sc in set_cookie_headers:
                        # raw_sc looks like: "sessionid=abc123; Path=/; HttpOnly"
                        prefix = cookie_name + "="
                        if raw_sc.startswith(prefix):
                            value_part = raw_sc[len(prefix):]
                            value = value_part.split(";", 1)[0]
                            values.append(value)

                    selected: Any = None
                    if values:
                        if strategy == "first":
                            selected = values[0]
                        elif strategy == "all":
                            selected = values
                        else:
                            # default "last"
                            selected = values[-1]

                    if selected is not None:
                        extracted_value = selected
                        extracted_var = step.store_as
                        state["vars"][step.store_as] = extracted_value
                        assertions["extracted_ok"] = True
                    else:
                        assertions["extracted_ok"] = False
                        if step.require_extracted:
                            ok = False
                            error_msg_parts.append(
                                f"failed to extract cookie {cookie_name!r} (strategy={strategy!r}) into '{step.store_as}'"
                            )

                error_msg = "; ".join(error_msg_parts) if error_msg_parts else None

                # Only capture body for logging when assertions failed
                body_for_log: Optional[str] = None
                if not ok:
                    if body_text is None:
                        try:
                            body_text = resp.text
                        except Exception:
                            body_text = None
                    body_for_log = body_text

                # --- Recon artifacts (always emitted; optionally richer in recon mode) ----
                recon_meta: Dict[str, Any] = {}

                # Normalize headers once
                hdrs = {str(k).lower(): str(v) for k, v in (headers_dict or {}).items()}

                # 1) Redirect chain
                # Always include at least the final hop so it's never empty.
                chain: List[Dict[str, Any]] = []

                # If redirects were followed, resp.history will contain prior hops.
                # If not, this will just be empty and we'll still append the final hop.
                try:
                    for h in (resp.history or []):
                        chain.append({"status": h.status_code, "location": h.headers.get("location")})
                except Exception:
                    pass

                chain.append({"status": resp.status_code, "location": resp.headers.get("location")})
                recon_meta["redirect_chain"] = chain

                # 2) Fingerprint headers (stable set)
                fp_keys = [
                    "server",
                    "via",
                    "x-powered-by",
                    "content-type",
                    "set-cookie",
                    "x-cache",
                    "cf-ray",
                    "cf-cache-status",
                    "x-amzn-requestid",
                    "x-amz-cf-id",
                    "x-served-by",
                    "fly-request-id",
                    "server-timing",
                ]
                fp: Dict[str, str] = {}
                for k in fp_keys:
                    v = hdrs.get(k)
                    if v:
                        fp[k] = v
                recon_meta["headers"] = fp

                # 3) Body hash (safe diffing)
                try:
                    content = resp.content or b""
                    if len(content) <= 2_000_000:
                        recon_meta["body_hash"] = hashlib.sha256(content).hexdigest()
                    else:
                        recon_meta["body_sha256"] = None
                        recon_meta["body_truncated_for_hash"] = len(content)
                except Exception:
                    recon_meta["body_sha256"] = None
                # -------------------------------------------------------------------------




                results.append(
                    {
                        "step": step.name,
                        "method": method,
                        "url": url,
                        "status_code": status,
                        "ok": ok,
                        "elapsed_ms": round(elapsed_ms, 2),
                        "bytes": size,
                        "error": error_msg,
                        "assertions": assertions,
                        "extracted_var": extracted_var,
                        "extracted_value": extracted_value,
                        "headers": headers or {},
                        "body": body_for_log,
                        "response_headers": headers_dict,
                        "attempts": attempts,
                        "recon": recon_meta,
                        "mode": mode_name,
                        "mode_meta": mode_meta,

                    }
                )

            except Exception as exc:
                elapsed_ms = (time.perf_counter() - started - waited) * 1000.0

                # right before results.append(...) in the except:
                mode_meta: Dict[str, Any] = {}
                recon_meta: Dict[str, Any] = {
                    "redirect_chain": [],
                    "headers": {},
                    "body_hash": None,
                }

                results.append(
                    {
                        "step": step.name,
                        "method": method,
                        "url": url,
                        "status_code": None,
                        "ok": False,
                        "elapsed_ms": round(elapsed_ms, 2),
                        "bytes": 0,
                        "error": f"{type(exc).__name__}: {exc}" if str(exc) else f"{type(exc).__name__}",
                        "assertions": {},
                        "extracted_var": None,
                        "extracted_value": None,
                        "headers": headers or {},
                        "body": None,
                        "response_headers": headers_dict,
                        "attempts": attempts or 1,
                        "recon": recon_meta,
                        "mode": mode_name,
                        "mode_meta": mode_meta,
                    }
                )

            if step.store_as:
                captured.add(step.store_as)

            # Early stop if this step failed and either:
            #  - global stop_on_first_failure is True, or
            #  - this step's stop_on_fail is True (unless globally ignored)
            if not results[-1]["ok"]:
                step_wants_stop = step.stop_on_fail and not ignore_step_stop_flags
                if stop_on_first_failure or step_wants_stop:
                    break

            # Mode-specific early stop: Auth Pressure
            # Stop the playbook once defensive signals appear (lockout / throttling),
            # to keep testing controlled and avoid hammering.
            if mode_name == "auth-pressure":
                mm = results[-1].get("mode_meta") or {}
                if mm.get("lockout_signal") is True or mm.get("auth_state") in ("rate_limited", "locked_out"):
                    break

    return results

def run_flow(
    flow: Flow,
    timeout: float = 10.0,
    max_rps: float = 2.0,
    stop_on_first_failure: bool = False,
    ignore_step_stop_flags: bool = False,
    initial_vars: Optional[Dict[str, Any]] = None,
    mode: str = "normal",
    allow_hosts: Iterable[str] = ()) -> List[Dict[str, Any]]:
    """
    Synchronous wrapper around _run_flow_async.
    """
    return asyncio.run(
        _run_flow_async(
            flow,
            timeout=timeout,
            max_rps=max_rps,
            stop_on_first_failure=stop_on_first_failure,
            ignore_step_stop_flags=ignore_step_stop_flags,
            initial_vars=initial_vars,
            mode=mode,
            allow_hosts=allow_hosts,
        )
    )
