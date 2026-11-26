"""Deception engine: routes a command to the right responder for the arm.

Arm A (static):     deterministic layer only; unknowns -> generic "command not found".
Arm B (generative): deterministic first, LLM for the long tail, no intent hint.
Arm C (adaptive):   like B, but the LLM (and generic responses) are conditioned
                    on the intent predicted so far this session.

Commands that do not exist on the emulated host (typos, invented names) get a plain
bash "command not found" in every arm and never reach the LLM (see known_commands.py).
Prompt-looking lines are stripped from LLM output before it is returned.

Returns a dict the caller logs: text, source, latency_ms, char_break.
"""
from __future__ import annotations

import re
import time
from typing import Optional

from . import deterministic, known_commands
from .llm_client import LLMClient
from .session_state import SessionState

GENERIC_NOT_FOUND = "{prog}: command not found"

# A shell prompt such as "root@srv-prod-01:~#" or "[root@srv-prod-01 ~]#" must never
# appear inside command output (a CentOS-style prompt leaked from the model once).
_PROMPT_LINE = re.compile(r"^\s*\[?[\w.-]+@[\w.-]+[ :~][^\n]*[#$]\s*$")


def strip_prompt_lines(text: str) -> str:
    if not text:
        return text
    kept = [ln for ln in text.split("\n") if not _PROMPT_LINE.match(ln.rstrip("\r"))]
    return "\n".join(kept).rstrip("\n")


class DeceptionEngine:
    def __init__(self, arm: str, llm: Optional[LLMClient]):
        self.arm = arm
        self.llm = llm

    def respond(self, command: str, state: SessionState,
                predicted_intent: Optional[str] = None,
                exec_mode: bool = False) -> dict:
        t0 = time.perf_counter()
        source = "deterministic"
        char_break = False

        handled, out = deterministic.handle(command, state)

        if not handled:
            known, bad_prog = known_commands.classify(command)
            if not known:
                out = known_commands.not_found(bad_prog, exec_mode)
            elif self.arm == "A":
                prog = command.strip().split()[0] if command.strip() else ""
                out = GENERIC_NOT_FOUND.format(prog=prog)
                source = "static"
            else:
                hint = predicted_intent if self.arm == "C" else None
                llm_out, char_break = (None, False)
                if self.llm is not None:
                    llm_out, char_break = self.llm.generate(command, state, intent_hint=hint)
                if llm_out is not None:
                    out, source = strip_prompt_lines(llm_out), "llm"
                else:
                    prog = command.strip().split()[0] if command.strip() else ""
                    out = GENERIC_NOT_FOUND.format(prog=prog)
                    source = "fallback"

        latency_ms = int((time.perf_counter() - t0) * 1000)
        return {"text": out, "source": source,
                "latency_ms": latency_ms, "char_break": char_break}
