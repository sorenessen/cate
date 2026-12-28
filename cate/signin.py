"""`cate sign-in`: guess passwords against a login and say, in plain terms, whether anyone got in.

Unlike http-fuzz, this command does not judge a login by its status codes. It knows each test
account's correct password, so it can answer the one question that matters:

    If someone attacks this login, do they get in before the login stops them?

Fixed code decides the verdict, in this order (a model cannot change it):

  1. Setup check. Sign in once with a known-good test account, then once with a deliberately wrong
     password. If the two answers cannot be told apart, the result is INCONCLUSIVE (exit 1): the
     success/wrong rules are wrong, so nothing was really tested.
  2. Fail (exit 3): more test accounts were opened than `max_opened` allows. This holds even if a
     block stopped the attack early, because an opened account is an opened account.
  3. Inconclusive (exit 1): a correct password was tried but not accepted; or too many answers matched
     none of the three rules; or no test account's password was in the guess list, so the attack
     could never have worked.
  4. Pass (exit 0): the attack could have worked (a correct password was in the list) and the login
     blocked the guessing before any account opened.

Safety, as part of this command:
  - It only ever sends the account names from the accounts file, and only `max_opened` can be opened.
  - It refuses any target that is not on this machine or a private network. There is no production path.
  - No password is ever written to an output file. Results say "guess 9 on account analyst".
  - The rate limit, host guard and the safety limits file apply exactly as they do for other commands.
"""
from __future__ import annotations

import asyncio
import csv
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import httpx

from .http_client import GuardedClient
from .safety import RateLimiter, TargetGuard

REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

# A wrong password that is not a real guess: used only by the setup check, never written out.
_SETUP_WRONG = "cate-setup-check-not-a-real-password-0000"

# Fewer unknown answers than this share are tolerated; above it the run is inconclusive.
MAX_UNKNOWN_SHARE = 0.2


class SignInError(Exception):
    """The sign-in test cannot be run as written (bad accounts file, bad rule, and so on)."""


# -----------------------------
# Matching a response
# -----------------------------
@dataclass
class Matcher:
    """A rule that says whether a response means success, a wrong password, or a block.

    Written in plain words, for example:
      status 200            the status code is exactly 200
      redirect              any redirect (301, 302, 303, 307, 308)
      redirect to /home     a redirect whose Location contains /home
      text Welcome          the body contains "Welcome" (case-insensitive)
      no text Invalid       the body does not contain "Invalid"
      header Set-Cookie     the response has that header
    """

    kind: str
    value: str
    raw: str

    def describe(self) -> str:
        return self.raw

    def matches(self, status: Optional[int], headers: Mapping[str, str], body: str) -> bool:
        if status is None:
            return False  # a request that errored out is never a match; it is "unknown"
        if self.kind == "status":
            return status == int(self.value)
        if self.kind == "redirect":
            if status not in REDIRECT_CODES:
                return False
            if not self.value:
                return True
            location = headers.get("location", "") or ""
            return self.value.lower() in location.lower()
        if self.kind == "text":
            return self.value.lower() in (body or "").lower()
        if self.kind == "no_text":
            return self.value.lower() not in (body or "").lower()
        if self.kind == "header":
            return self.value.lower() in {k.lower() for k in headers.keys()}
        return False


def parse_matcher(spec: str, where: str) -> Matcher:
    text = " ".join((spec or "").split())
    if not text:
        raise SignInError(f"{where} is empty. Write something like 'status 200' or 'redirect to /home'.")
    low = text.lower()

    m = re.fullmatch(r"status\s+(\d{3})", low)
    if m:
        return Matcher("status", m.group(1), text)
    if low == "redirect":
        return Matcher("redirect", "", text)
    m = re.fullmatch(r"redirect\s+to\s+(.+)", text, re.IGNORECASE)
    if m:
        return Matcher("redirect", m.group(1).strip(), text)
    m = re.fullmatch(r"(?:no|not)\s+text\s+(.+)", text, re.IGNORECASE)
    if m:
        return Matcher("no_text", m.group(1).strip(), text)
    m = re.fullmatch(r"text\s+(.+)", text, re.IGNORECASE)
    if m:
        return Matcher("text", m.group(1).strip(), text)
    m = re.fullmatch(r"header\s+([A-Za-z0-9-]+)", text, re.IGNORECASE)
    if m:
        return Matcher("header", m.group(1).strip(), text)
    raise SignInError(
        f"{where} is not a rule CATE understands: {text!r}. Use 'status N', 'redirect', "
        "'redirect to <path>', 'text <words>', 'no text <words>' or 'header <name>'."
    )


# -----------------------------
# Accounts and config
# -----------------------------
@dataclass
class Account:
    name: str        # the test account's user name; not a secret
    password: str    # its real password; used to set up and score the test, never written out
    role: str = "target"  # "target" (attacked) or "real-person" (added in a later step)


def load_accounts(path: Path) -> List[Account]:
    """Read name,password,role rows. A header row naming the columns is optional."""
    try:
        rows = list(csv.reader(path.read_text(encoding="utf-8").splitlines()))
    except OSError as e:
        raise SignInError(f"Cannot read the accounts file {path}: {e}")
    rows = [r for r in rows if any(c.strip() for c in r)]
    if not rows:
        raise SignInError(f"The accounts file {path} has no accounts.")

    idx = {"name": 0, "password": 1, "role": 2}
    first = [c.strip().lower() for c in rows[0]]
    if "name" in first and "password" in first:
        idx = {k: first.index(k) for k in ("name", "password") }
        idx["role"] = first.index("role") if "role" in first else None
        rows = rows[1:]

    accounts: List[Account] = []
    for n, row in enumerate(rows, 1):
        try:
            name = row[idx["name"]].strip()
            password = row[idx["password"]].strip()
        except IndexError:
            raise SignInError(f"The accounts file {path}, row {n}, needs at least a name and a password.")
        role_col = idx.get("role")
        role = (row[role_col].strip().lower() if role_col is not None and len(row) > role_col and row[role_col].strip() else "target")
        if role not in ("target", "real-person"):
            raise SignInError(f"The accounts file {path}, row {n}: role must be 'target' or 'real-person', not {role!r}.")
        if not name or not password:
            raise SignInError(f"The accounts file {path}, row {n}, needs both a name and a password.")
        accounts.append(Account(name=name, password=password, role=role))

    if not any(a.role == "target" for a in accounts):
        raise SignInError(f"The accounts file {path} has no target accounts. Mark at least one account's role as 'target'.")
    return accounts


def load_guesses(path: Path) -> List[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError as e:
        raise SignInError(f"Cannot read the guess list {path}: {e}")
    guesses = [line.rstrip("\r\n") for line in lines if line.strip()]
    if not guesses:
        raise SignInError(f"The guess list {path} is empty.")
    return guesses


@dataclass
class SignInConfig:
    url: str
    method: str
    body_template: str
    accounts: List[Account]
    guesses: List[str]
    success: Matcher
    wrong: Matcher
    blocked: Matcher
    max_opened: int = 0
    max_rps: float = 5.0
    timeout: float = 10.0
    headers: Optional[Dict[str, str]] = None
    allow_hosts: Tuple[str, ...] = ()


# -----------------------------
# The run
# -----------------------------
@dataclass
class Attempt:
    account: str
    role: str
    guess_index: int        # the global attack attempt number, 1-based
    account_guess: int      # which guess for this account, 1-based
    classification: str     # success | wrong | blocked | unknown | error
    status_code: Optional[int]
    elapsed_ms: float
    error: Optional[str] = None

    def row(self) -> Dict[str, Any]:
        """A JSONL row. It never holds a password: results say 'guess N on account X'."""
        return {
            "account": self.account,
            "role": self.role,
            "guess_index": self.guess_index,
            "account_guess": self.account_guess,
            "classification": self.classification,
            "status_code": self.status_code,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "error": self.error,
        }


@dataclass
class SignInResult:
    verdict: str            # pass | fail | inconclusive
    reason_code: str        # a short machine code, also mapped to plain words for the app
    headline: str
    attempts: List[Attempt] = field(default_factory=list)
    opened: List[Dict[str, Any]] = field(default_factory=list)
    blocked_at: Optional[int] = None
    first_opened_at: Optional[int] = None
    unknown: int = 0
    targets: int = 0
    could_have_worked: bool = False

    @property
    def exit_code(self) -> int:
        return {"pass": 0, "fail": 3, "inconclusive": 1}[self.verdict]

    @property
    def severity(self) -> str:
        return "high" if self.verdict == "fail" else "none"


class _Sender:
    """Sends one sign-in attempt, honoring the rate limit and the host guard, following no redirects."""

    def __init__(self, client: GuardedClient, config: SignInConfig, limiter: RateLimiter) -> None:
        self.client, self.config, self.limiter = client, config, limiter

    @staticmethod
    def _fill(template: str, username: str, password: str) -> str:
        return template.replace("{username}", username).replace("{password}", password)

    async def send(self, username: str, password: str) -> Tuple[Optional[int], Mapping[str, str], str, Optional[str], float]:
        """Send one attempt. Returns (status, headers, body, error, elapsed_ms); the rate-limit wait is not counted."""
        url = self._fill(self.config.url, username, password)
        body = self._fill(self.config.body_template, username, password) if self.config.body_template else None
        await self.limiter.wait()
        start = datetime.now(timezone.utc)
        try:
            resp = await self.client.request(
                self.config.method.upper(), url,
                headers=self.config.headers or None,
                content=body,
                timeout=self.config.timeout,
            )
        except Exception as exc:  # noqa: BLE001  (a connect/timeout error is just an "unknown" answer)
            elapsed = (datetime.now(timezone.utc) - start).total_seconds() * 1000.0
            return None, {}, "", f"{type(exc).__name__}: {exc}".rstrip(": "), elapsed
        elapsed = (datetime.now(timezone.utc) - start).total_seconds() * 1000.0
        try:
            text = resp.text
        except Exception:  # noqa: BLE001
            text = ""
        return resp.status_code, resp.headers, text, None, elapsed

    def classify(self, status: Optional[int], headers: Mapping[str, str], body: str) -> str:
        if self.config.success.matches(status, headers, body):
            return "success"
        if self.config.blocked.matches(status, headers, body):
            return "blocked"
        if self.config.wrong.matches(status, headers, body):
            return "wrong"
        return "unknown"


async def _setup_check(sender: _Sender, account: Account) -> Optional[str]:
    """Return a reason the test is inconclusive, or None if CATE can tell success from a wrong password."""
    s1, h1, b1, err1, _ = await sender.send(account.name, account.password)
    if err1 is not None:
        return f"the login could not be reached for the setup check ({err1})"
    s2, h2, b2, err2, _ = await sender.send(account.name, _SETUP_WRONG)
    if err2 is not None:
        return f"the login could not be reached for the setup check ({err2})"

    good_is_success = sender.config.success.matches(s1, h1, b1)
    good_is_wrong = sender.config.wrong.matches(s1, h1, b1)
    bad_is_success = sender.config.success.matches(s2, h2, b2)
    bad_is_wrong = sender.config.wrong.matches(s2, h2, b2)

    if not good_is_success:
        return ("signing in with a correct test password did not match the success rule "
                f"({sender.config.success.describe()!r}). Check the rule or the account's password.")
    if good_is_wrong:
        return (f"a correct sign-in matched the wrong-password rule ({sender.config.wrong.describe()!r}) as well as "
                "the success rule, so the two cannot be told apart.")
    if bad_is_success:
        return (f"a wrong password matched the success rule ({sender.config.success.describe()!r}), "
                "so CATE cannot tell a real sign-in from a failed one.")
    if not bad_is_wrong:
        return (f"a wrong password did not match the wrong-password rule ({sender.config.wrong.describe()!r}). "
                "Check that rule.")
    return None


def _verdict(config: SignInConfig, attempts: List[Attempt], opened: List[Dict[str, Any]], blocked_at: Optional[int],
             per_account_sent: Dict[str, int]) -> SignInResult:
    targets = [a for a in config.accounts if a.role == "target"]
    unknown = sum(1 for a in attempts if a.classification in ("unknown", "error"))
    total = len(attempts)
    first_opened_at = opened[0]["guess_index"] if opened else None
    could_have_worked = any(a.password in config.guesses for a in targets)

    base = dict(attempts=attempts, opened=opened, blocked_at=blocked_at, first_opened_at=first_opened_at,
                unknown=unknown, targets=len(targets), could_have_worked=could_have_worked)

    # 2. An opened account fails the test, early block or not.
    if len(opened) > config.max_opened:
        where = f" The first opened at guess {first_opened_at}." if first_opened_at else ""
        blk = f" Blocking started at guess {blocked_at}." if blocked_at else " Nothing ever blocked the guessing."
        headline = f"{len(opened)} of {len(targets)} test account(s) were opened, and the limit is {config.max_opened}.{where}{blk}"
        return SignInResult("fail", "accounts_opened", headline, **base)

    # 3a. A correct password was tried on an account that never opened -> the rules or the account are wrong.
    opened_names = {o["account"] for o in opened}
    for a in targets:
        if a.name in opened_names:
            continue
        pos = config.guesses.index(a.password) + 1 if a.password in config.guesses else None
        if pos is not None and per_account_sent.get(a.name, 0) >= pos:
            headline = ("A correct password was tried but the login did not accept it, so CATE cannot trust the "
                        "result. Check the success rule or the account's password in the accounts file.")
            return SignInResult("inconclusive", "correct_rejected", headline, **base)

    # 3b. Too many answers matched none of the three rules.
    if total and unknown >= max(1, int(MAX_UNKNOWN_SHARE * total)) and unknown == total:
        headline = f"Every one of the {total} answer(s) matched none of the success, wrong or blocked rules, so nothing was tested."
        return SignInResult("inconclusive", "too_many_unknown", headline, **base)
    if total and unknown > int(MAX_UNKNOWN_SHARE * total):
        headline = f"{unknown} of {total} answers matched none of the success, wrong or blocked rules, so the result cannot be trusted."
        return SignInResult("inconclusive", "too_many_unknown", headline, **base)

    # 3c. The attack could not have worked: no target's correct password was in the guess list.
    if not could_have_worked:
        headline = ("No test account's password was in the guess list, so this attack could never have worked. "
                    "Add a target's real password to the list to prove the login stops it.")
        return SignInResult("inconclusive", "could_not_work", headline, **base)

    # 4. Nobody got in, and the attack could have worked -> the login blocked it in time.
    blk = f" Blocking started at guess {blocked_at}." if blocked_at else ""
    headline = f"No accounts were opened. The login stopped the guessing before any password worked.{blk}"
    return SignInResult("pass", "blocked_in_time", headline, **base)


async def _attack(sender: _Sender, config: SignInConfig) -> SignInResult:
    setup_target = next(a for a in config.accounts if a.role == "target")
    reason = await _setup_check(sender, setup_target)
    if reason is not None:
        return SignInResult("inconclusive", "inconclusive_setup",
                            f"CATE could not tell a correct sign-in from a wrong one: {reason}", targets=sum(1 for a in config.accounts if a.role == "target"))

    attempts: List[Attempt] = []
    opened: List[Dict[str, Any]] = []
    per_account_sent: Dict[str, int] = {}
    blocked_at: Optional[int] = None
    attempt_no = 0

    for account in [a for a in config.accounts if a.role == "target"]:
        if blocked_at is not None:
            break
        for j, guess in enumerate(config.guesses, 1):
            attempt_no += 1
            per_account_sent[account.name] = j
            status, headers, body, err, elapsed_ms = await sender.send(account.name, guess)
            kind = "error" if err is not None else sender.classify(status, headers, body)
            attempts.append(Attempt(account.name, account.role, attempt_no, j, kind, status, elapsed_ms, err))
            if kind == "success":
                opened.append({"account": account.name, "guess_index": attempt_no, "account_guess": j})
                break  # stop at the door: do not keep trying this account or use the session
            if kind == "blocked":
                blocked_at = attempt_no
                break
        else:
            continue
        if blocked_at is not None:
            break

    return _verdict(config, attempts, opened, blocked_at, per_account_sent)


async def run_sign_in_async(config: SignInConfig) -> SignInResult:
    limiter = RateLimiter(config.max_rps)
    guard = TargetGuard([config.url], config.allow_hosts)
    timeout = httpx.Timeout(config.timeout)
    async with GuardedClient(guard=guard, limiter=limiter, timeout=timeout) as client:
        sender = _Sender(client, config, limiter)
        return await _attack(sender, config)


def run_sign_in(config: SignInConfig) -> SignInResult:
    return asyncio.run(run_sign_in_async(config))


# -----------------------------
# What the test leaves behind (no password ever appears in any of this)
# -----------------------------
# Plain wording for each finding code, shared with the app's history view.
FINDINGS = {
    "sign_in_accounts_opened": "The attack signed in to at least one test account.",
    "sign_in_no_block": "The login never blocked the guessing.",
    "sign_in_blocked_in_time": "The login blocked the guessing before any account opened.",
    "sign_in_inconclusive_setup": "CATE could not tell a correct sign-in from a wrong one, so nothing was tested.",
    "sign_in_could_not_work": "No test account's password was in the guess list, so the attack could not have worked.",
    "sign_in_correct_rejected": "A correct password was tried but not accepted; check the success rule.",
    "sign_in_too_many_unknown": "Too many answers matched none of the success, wrong or blocked rules.",
}


def notes_for(result: SignInResult) -> List[str]:
    if result.verdict == "fail":
        notes = ["sign_in_accounts_opened"]
        if result.blocked_at is None:
            notes.append("sign_in_no_block")
        return notes
    if result.verdict == "pass":
        return ["sign_in_blocked_in_time"]
    return {
        "inconclusive_setup": ["sign_in_inconclusive_setup"],
        "correct_rejected": ["sign_in_correct_rejected"],
        "too_many_unknown": ["sign_in_too_many_unknown"],
        "could_not_work": ["sign_in_could_not_work"],
    }.get(result.reason_code, [])


def attempt_rows(result: SignInResult) -> List[Dict[str, Any]]:
    return [a.row() for a in result.attempts]


def build_summary(config: SignInConfig, result: SignInResult, env: Optional[str] = None) -> Dict[str, Any]:
    targets = [a for a in config.accounts if a.role == "target"]
    return {
        "kind": "sign-in",
        "mode": "sign-in",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "env": env,
        "target": {"method": config.method, "url": config.url},  # a template; no real password
        "verdict": result.verdict,
        "reason": result.reason_code,
        "headline": result.headline,
        "rules": {
            "success": config.success.describe(),
            "wrong": config.wrong.describe(),
            "blocked": config.blocked.describe(),
        },
        "accounts": [
            {"name": a.name, "role": a.role, "password_in_guess_list": a.password in config.guesses}
            for a in config.accounts
        ],
        "targets": len(targets),
        "guesses": len(config.guesses),
        "max_opened": config.max_opened,
        "attempts": len(result.attempts),
        "accounts_opened": len(result.opened),
        "opened": result.opened,          # account name + guess number only, never a password
        "blocked_at": result.blocked_at,
        "first_opened_at": result.first_opened_at,
        "unknown": result.unknown,
        "could_have_worked": result.could_have_worked,
    }


def build_signals(result: SignInResult) -> Dict[str, Any]:
    avg = round(sum(a.elapsed_ms for a in result.attempts) / len(result.attempts), 3) if result.attempts else None
    return {
        "kind": "sign-in",
        "mode": "sign-in",
        "ok": result.verdict == "pass",
        "severity": result.severity,
        "verdict": result.verdict,
        "counts": {
            "targets": result.targets,
            "accounts_opened": len(result.opened),
            "attempts": len(result.attempts),
            "unknown": result.unknown,
        },
        "latency": {"avg_ms": avg} if avg is not None else {},
        "notes": notes_for(result),
        "headline": result.headline,
        "blocked_at": result.blocked_at,
        "first_opened_at": result.first_opened_at,
    }
