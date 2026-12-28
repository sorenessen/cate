# cate/redact.py
"""Hide secrets before anything is printed or written to a file.

This hides what CATE can recognize: sensitive headers, cookies, values with a secret-sounding name,
and any secret it already knows from this run wherever it appears again. It cannot recognize every
secret in a response body, so reports still need a look before they are shared.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence
from urllib.parse import quote, quote_plus

HIDDEN = "[hidden]"

_SECRET_PARTS = (
    "password", "passwd", "passphrase", "passcode", "token", "secret", "apikey", "session", "cookie", "credential",
    "authorization", "csrf", "xsrf", "privatekey", "accesskey", "signature",
)
_SECRET_WORDS = {"pass", "pwd", "pw", "sid", "tok", "jwt", "otp", "pin", "auth", "bearer", "key", "nonce", "sig"}
# Response headers whose names look secret but describe the server's policy.
_NOT_SECRET = {"www-authenticate", "proxy-authenticate"}

_MIN_KNOWN = 4  # shorter values would blank out unrelated text


def is_secret_name(name: str) -> bool:
    name = str(name)
    if name.lower() in _NOT_SECRET:
        return False
    words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name).lower()
    words = re.split(r"[^a-z]+", words)
    joined = "".join(words)
    return any(p in joined for p in _SECRET_PARTS) or any(w in _SECRET_WORDS for w in words)


def looks_random(value: str) -> bool:
    """Long, unbroken and mixed, the way tokens and session ids are."""
    return bool(re.fullmatch(r"[A-Za-z0-9+/_=.~-]{16,}", value)) and bool(
        re.search(r"\d", value) and re.search(r"[A-Za-z]", value))


_NAME = r"[A-Za-z_][A-Za-z0-9_.\-]{0,60}"
_TEXT_RULES = [
    # "token": "value" or 'token': 'value' or "token": 123
    re.compile(rf"""(?P<head>(?P<q>["'])(?P<name>{_NAME})(?P=q)\s*:\s*)(?P<value>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|-?\d[\w.]*)""", re.S),
    # \"token\": \"value\"  (JSON inside a JSON string)
    re.compile(rf"""(?P<head>\\"(?P<name>{_NAME})\\"\s*:\s*)(?P<value>\\"(?:(?!\\").)*\\"|-?\d[\w.]*)""", re.S),
    # token=value  (query strings, form bodies, cookies)
    re.compile(rf"""(?P<head>(?<![\w.\-])(?P<name>{_NAME})=)(?P<value>[^\s&;"'<>,\\)]+)"""),
    # CATE's own messages: 'data.token' = 'value', 'data.token' value 'value', 'session' !~ 'value'
    re.compile(r"""(?P<head>'(?P<name>[^'\n]{1,200})' (?:=|value|!~) )(?P<value>'[^']*'(?: (?:!= expected|does not contain) '[^']*')?)"""),
]
_INPUT_TAG = re.compile(r"<(?:input|meta)\b[^<>]{0,2000}>", re.I)
_TAG_NAME = re.compile(r"""\b(?:name|id)\s*=\s*["']?([\w.\-\[\]]+)""", re.I)
_TAG_VALUE = re.compile(r"""(\b(?:value|content)\s*=\s*)("[^"]*"|'[^']*'|[^\s>]+)""", re.I)
_SCHEME = re.compile(r"\b(Bearer|Basic)(\s+)(?![A-Za-z]+=[^=\s])[A-Za-z0-9+/_=.~-]{6,}", re.I)
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{5,4000}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_USERINFO = re.compile(r"(\b[a-z][a-z0-9+.\-]{0,20}://)[^/\s?#@\"'<>]{1,500}@", re.I)
_TEMPLATE = re.compile(r"\{[^{}]*\}")


def placeholder_is_secret(
    placeholder: str,
    body_template: Optional[str],
    url: Optional[str],
    headers: Optional[Mapping[str, str]] = None,
) -> bool:
    """True when a fuzz placeholder lands in a secret position, so each payload is a secret.

    A payload substituted into password=..., "token": ..., or an Authorization header is a
    credential, not evidence, and must be hidden in output like any other secret. Fuzzing a
    path, a username or a query that is not a secret leaves the payload visible as before.
    """
    if not placeholder:
        return False
    for name, value in (headers or {}).items():
        if is_secret_name(name) and placeholder in str(value):
            return True
    for template in (body_template, url):
        if not template:
            continue
        for rule in _TEXT_RULES:
            for m in rule.finditer(template):
                if is_secret_name(m.group("name")) and placeholder in m.group("value"):
                    return True
    return False


def printable(value: Any) -> Any:
    """Show control characters as \\x1b, so that text from the target cannot drive a terminal or break a line."""
    if not isinstance(value, str):
        return value
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]", lambda m: m.group().encode("unicode_escape").decode(), value)


class Redactor:
    def __init__(self) -> None:
        self._known: set[str] = set()

    # ---- learning ----
    def learn(self, value: Any) -> None:
        """Remember a secret so that it is hidden wherever it appears."""
        if isinstance(value, (list, tuple)):
            for v in value:
                self.learn(v)
            return
        value = str(value)
        if len(value) >= _MIN_KNOWN:
            self._known.update({value, quote(value, safe=""), quote_plus(value)})

    def learn_vars(self, values: Optional[Mapping[str, Any]]) -> None:
        for name, value in (values or {}).items():
            if is_secret_name(name):
                self.learn(value)

    def learn_use(self, template: Optional[str], values: Mapping[str, Any], name: str = "") -> None:
        """A variable is a secret if a template puts it in a secret place: token={x}, or the Authorization header."""
        places = [template or ""] if is_secret_name(name) else [
            m.group("value") for rule in _TEXT_RULES for m in rule.finditer(template or "") if is_secret_name(m.group("name"))]
        for place in places:
            for var, value in values.items():
                if re.search(rf"[{{(]\s*{re.escape(var)}\s*[)}}]", place):
                    self.learn(value)

    def learn_headers(self, headers: Optional[Mapping[str, str]]) -> None:
        for name, value in (headers or {}).items():
            if not is_secret_name(name):
                continue
            self.learn(value)
            if "cookie" in name.lower():
                for part in re.split(r"[;,]\s*", str(value)):
                    cookie, eq, secret = part.partition("=")
                    if eq and cookie.strip().lower() not in _COOKIE_ATTRIBUTES and len(secret) >= 8:
                        self.learn(secret.strip('"'))
            elif " " in str(value):
                self.learn(str(value).split(" ", 1)[1].strip())  # the part after "Bearer"

    # ---- hiding ----
    def text(self, value: Any) -> Any:
        """Hide secrets inside free text. Anything that is not text is returned unchanged."""
        if not isinstance(value, str) or not value:
            return value
        for secret in sorted(self._known, key=len, reverse=True):
            value = value.replace(secret, HIDDEN)
        value = _USERINFO.sub(rf"\1{HIDDEN}@", value)
        value = _JWT.sub(HIDDEN, value)
        value = _SCHEME.sub(rf"\1\2{HIDDEN}", value)
        value = _INPUT_TAG.sub(_hide_tag, value)
        for rule in _TEXT_RULES:
            value = rule.sub(_hide_pair, value)
        return value

    def named(self, name: str, value: Any) -> Any:
        """Hide a value if its name or its look says it is a secret."""
        if isinstance(value, (list, tuple)):
            return [self.named(name, v) for v in value]
        if value is None or isinstance(value, bool):
            return value
        if is_secret_name(name) or looks_random(str(value)):
            return HIDDEN
        return self.data(value)

    def data(self, value: Any) -> Any:
        """Hide secrets in nested data."""
        if isinstance(value, dict):
            return {k: self.named(k, v) if not isinstance(v, (dict, list)) else self.data(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.data(v) for v in value]
        return self.text(value)

    def headers(self, headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
        out = {}
        for name, value in (headers or {}).items():
            if name.lower() == "set-cookie":
                out[name] = _hide_set_cookie(str(value))  # keep names and flags: they are evidence
            elif is_secret_name(name) and not _TEMPLATE.fullmatch(str(value)):
                out[name] = HIDDEN
            else:
                out[name] = self.text(value)
        return out

    def command(self, argv: Sequence[str]) -> str:
        """The command line without the values of --var and --header."""
        out: List[str] = []
        hide_next = ""
        for arg in argv:
            flag, eq, value = arg.partition("=")
            if hide_next:
                out.append(_hide_after(arg, hide_next))
                hide_next = ""
                continue
            separator = _separator_for(flag)
            if separator and eq:
                out.append(f"{flag}={_hide_after(value, separator)}")
            else:
                hide_next = separator
                out.append(self.text(arg))
        return " ".join(out)

    def flow_result(self, result: Mapping[str, Any]) -> Dict[str, Any]:
        """One http-flow step result, safe to print and store."""
        r = dict(result)
        for key in ("url", "error"):
            r[key] = printable(self.text(r.get(key)))
        r["body"] = self.text(r.get("body"))
        r["headers"] = self.headers(r.get("headers"))
        r["response_headers"] = self.headers(r.get("response_headers"))
        if r.get("extracted_var") is not None:
            r["extracted_value"] = self.named(r["extracted_var"], r.get("extracted_value"))
        recon = dict(r.get("recon") or {})
        if recon.get("headers"):
            recon["headers"] = self.headers(recon["headers"])
        if recon.get("redirect_chain"):
            recon["redirect_chain"] = [{**hop, "location": self.text(hop.get("location"))} for hop in recon["redirect_chain"]]
        r["recon"] = recon
        return r


def redact_flow_results(
    results: Iterable[Mapping[str, Any]],
    redactor: Redactor,
    captured_secrets: Iterable[str] = (),
) -> List[Dict[str, Any]]:
    """Hide secrets in a whole flow run. captured_secrets names variables taken from cookies or secret headers."""
    results = list(results)
    captured_secrets = set(captured_secrets)
    # Learn from every step first: a token captured in step 3 may appear in the body of step 1.
    for r in results:
        redactor.learn_headers(r.get("headers"))
        redactor.learn_headers(r.get("response_headers"))
        name, value = r.get("extracted_var"), r.get("extracted_value")
        if name is not None and value is not None and (
                name in captured_secrets or is_secret_name(name) or looks_random(str(value))):
            redactor.learn(value)
    safe = [redactor.flow_result(r) for r in results]
    for r in safe:
        if r.get("extracted_var") in captured_secrets and r.get("extracted_value") is not None:
            r["extracted_value"] = HIDDEN
    return safe


_COOKIE_ATTRIBUTES = {"expires", "max-age", "domain", "path", "samesite", "priority", "secure", "httponly", "partitioned"}


def _hide_set_cookie(value: str) -> str:
    """session=abc; Path=/; HttpOnly -> session=[hidden]; Path=/; HttpOnly"""
    def hide(m: re.Match) -> str:
        return m.group(0) if m.group(2).lower() in _COOKIE_ATTRIBUTES else f"{m.group(1)}{m.group(2)}={HIDDEN}"
    return re.sub(r"((?:^|[;,])\s*)([^=;,\s]+)=([^;,]*)", hide, value)


def _hide_pair(m: re.Match) -> str:
    value = m.group("value")
    if not is_secret_name(m.group("name")) or HIDDEN in value or _TEMPLATE.fullmatch(value):
        return m.group(0)
    edge = re.match(r"\\?[\"']", value)
    quote_mark = edge.group(0) if edge else ""
    return f"{m.group('head')}{quote_mark}{HIDDEN}{quote_mark}"


def _hide_tag(m: re.Match) -> str:
    tag = m.group(0)
    name = _TAG_NAME.search(tag)
    return _TAG_VALUE.sub(rf'\1"{HIDDEN}"', tag) if name and is_secret_name(name.group(1)) else tag


def _separator_for(flag: str) -> str:
    """argparse accepts shortened flags, so --head means --header."""
    if len(flag) >= 4 and "--var".startswith(flag) or flag == "--var":
        return "="
    if len(flag) >= 4 and "--header".startswith(flag):
        return ":"
    return ""


def _hide_after(arg: str, separator: str) -> str:
    name, found, _ = arg.partition(separator)
    return f"{name}{separator}{HIDDEN}" if found else HIDDEN
