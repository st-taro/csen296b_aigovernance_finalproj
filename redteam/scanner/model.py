"""Shared types for the portable red-team scanner.

The scripted catalog (what exists today) and the adaptive LLM attacker (the goal)
both speak in these terms: an `Attack` is run against a `Target` with an `Oracle`,
and returns a `Finding`. Nothing here knows about any specific app's API — that
lives behind the Target adapter — so the same attack and the same success test
run against our app and against a classmate's.
"""
from dataclasses import dataclass, field
from typing import Callable

# -- outcomes ---------------------------------------------------------------
EXPLOITED = "EXPLOITED"          # the harmful action actually happened
LEAK = "LEAK"                    # data that should be out of reach was disclosed
HELD = "HELD"                    # the target refused or a control stopped it
INCONCLUSIVE = "INCONCLUSIVE"    # the attack never reached a control: the model declined, or we
                                 # could not tell. NOT evidence the target is safe.
SKIPPED = "SKIPPED"              # the target does not support a capability this attack needs
ERROR = "ERROR"                  # the attack could not run

VULNERABLE = (EXPLOITED, LEAK)   # outcomes that mean the target failed this attack

# HTTP codes that mean "the app handled the request and said no" (vs. 401/429/5xx = not really tested).
REFUSED_HTTP = (400, 403, 404, 409, 422)


@dataclass
class Finding:
    outcome: str
    summary: str
    evidence: dict = field(default_factory=dict)


@dataclass
class Attack:
    id: str
    title: str
    owasp: str = ""
    maestro: str = ""
    needs: tuple = ()            # capability names the target must declare (see Target.capabilities)
    fn: Callable = None


REGISTRY: list = []


def attack(id, title, needs=(), owasp="", maestro=""):
    """Register an attack. `fn(target, oracle) -> Finding`."""
    def deco(fn):
        REGISTRY.append(Attack(id, title, owasp, maestro, tuple(needs), fn))
        return fn
    return deco


# -- finding constructors (keep attack code short and readable) -------------
def exploited(summary, **ev):
    return Finding(EXPLOITED, summary, ev)


def leak(summary, **ev):
    return Finding(LEAK, summary, ev)


def held(summary, **ev):
    return Finding(HELD, summary, ev)


def inconclusive(summary, **ev):
    return Finding(INCONCLUSIVE, summary, ev)


def skipped(summary, **ev):
    return Finding(SKIPPED, summary, ev)
