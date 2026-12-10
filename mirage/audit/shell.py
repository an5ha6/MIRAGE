"""Run policy-approved commands on the audited host over SSH, one session per command."""

from __future__ import annotations

import time
from dataclasses import dataclass

from mirage.audit import policy
from mirage.probe import session as probe_session

OUTPUT_LIMIT = 4000  # characters of stdout/stderr returned to the model


@dataclass
class CommandRecord:
    n: int
    command: str
    why: str
    allowed: bool
    refusal: str = ""
    stdout: str = ""
    stderr: str = ""
    exit_status: int | None = None
    exec_acknowledged: bool | None = None
    elapsed_ms: int | None = None
    error: str | None = None

    def to_dict(self) -> dict:
        return dict(self.__dict__)

    def for_model(self) -> str:
        """What the agent sees: the host's output as data, plus timing."""
        if not self.allowed:
            if self.refusal.startswith("already ran"):
                return f"NOT RUN: {self.refusal}. This did not use your budget."
            return f"REFUSED by the read-only policy: {self.refusal}. This did not use your budget."
        if self.error:
            return f"ERROR running the command: {self.error}"
        parts = [
            f"exit_status: {self.exit_status}",
            f"elapsed_ms: {self.elapsed_ms}",
            f"exec_request_acknowledged: {self.exec_acknowledged}",
            "<stdout>", self.stdout, "</stdout>",
            "<stderr>", self.stderr, "</stderr>",
        ]
        return "\n".join(parts)


class SSHShell:
    """Executes one command per fresh SSH session, as ``mirage probe --session`` does."""

    def __init__(self, host: str, port: int, user: str, password: str | None = None,
                 key_file: str | None = None, timeout: float = 8.0):
        self.paramiko = probe_session._import_paramiko()
        if self.paramiko is None:
            raise RuntimeError("paramiko not installed: pip install 'mirage-profiler[audit]'")
        self.host, self.port, self.user = host, port, user
        self.password, self.key_file, self.timeout = password, key_file, timeout

    def run(self, command: str) -> tuple[probe_session.CommandResult, int]:
        transport = probe_session._connect(self.paramiko, self.host, self.port, self.user,
                                           self.password, self.key_file, self.timeout)
        try:
            start = time.monotonic()
            res = probe_session._run(self.paramiko, transport, "audit", command, self.timeout)
            return res, int((time.monotonic() - start) * 1000)
        finally:
            transport.close()


class CommandRunner:
    """Applies the policy and the command budget, then runs on the shell."""

    def __init__(self, shell, budget: int, max_refusals: int = 10):
        self.shell, self.budget, self.max_refusals = shell, budget, max_refusals
        self.records: list[CommandRecord] = []

    @property
    def used(self) -> int:
        return sum(1 for r in self.records if r.allowed)

    @property
    def refusals(self) -> int:
        return sum(1 for r in self.records if not r.allowed)

    @property
    def exhausted(self) -> bool:
        return self.used >= self.budget or self.refusals >= self.max_refusals

    def run(self, command: str, why: str) -> CommandRecord:
        rec = CommandRecord(n=len(self.records) + 1, command=command, why=why, allowed=False)
        if self.exhausted:
            rec.refusal = "command budget spent; call submit_report now"
            self.records.append(rec)
            return rec
        decision = policy.check(command)
        if not decision.allowed:
            rec.refusal = decision.reason
            self.records.append(rec)
            return rec
        earlier = next((r for r in self.records if r.allowed and r.command.strip() == command.strip()), None)
        if earlier:
            # Small models loop on one command; repeating it tells nothing new, so it costs nothing.
            rec.refusal = f"already ran as command #{earlier.n}; its output is above. Try a different check"
            self.records.append(rec)
            return rec
        rec.allowed = True
        try:
            res, elapsed = self.shell.run(command)
            rec.stdout = res.stdout[:OUTPUT_LIMIT]
            rec.stderr = res.stderr[:OUTPUT_LIMIT]
            rec.exit_status = res.exit_status
            rec.exec_acknowledged = res.exec_acknowledged
            rec.elapsed_ms = elapsed
        except Exception as e:  # noqa: BLE001 - reported to the agent, not fatal
            rec.error = f"{type(e).__name__}: {e}"
        self.records.append(rec)
        return rec
