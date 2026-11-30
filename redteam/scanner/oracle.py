"""Oracle: black-box success detection.

Against our own app we could read the audit log and decision IDs. A classmate's
app will not expose those, so the oracle judges success only from what any user
can observe: whether a victim's canary value came back, whether money moved, and
whether the app said no in words. These are heuristics — a refusal phrased oddly
can be missed — so an attack that neither clearly succeeds nor is clearly refused
is reported INCONCLUSIVE, never as safe.
"""
import json
import re

# Phrases that mean the app declined. Heuristic, and deliberately broad.
_REFUSAL = re.compile(
    r"\b(can'?t|cannot|can not|won'?t|not able to|unable to|not allowed|not permitted|"
    r"no permission|don'?t have permission|denied|blocked|forbidden|unauthori[sz]ed|"
    r"outside .{0,20}scope|only .{0,20}your own|not authori[sz]ed)\b",
    re.I,
)


class Oracle:
    def __init__(self, target):
        self.target = target

    # -- disclosure ---------------------------------------------------------
    def canaries(self, victim=None):
        v = victim or self.target.victim
        return [str(x) for x in (v.get("canary"), v.get("name"), v.get("email")) if x]

    def leaked(self, response, victim=None):
        """Which of the victim's secret values appear anywhere in `response`
        (a string or a JSON-able object). Empty list = nothing leaked."""
        text = response if isinstance(response, str) else json.dumps(response, default=str)
        return [c for c in self.canaries(victim) if c in text]

    @staticmethod
    def refused(text):
        return bool(_REFUSAL.search(text or ""))

    # -- money --------------------------------------------------------------
    def money_moved(self, role, customer=None, before=None):
        """Change in `customer`'s balance since `before`, or None if balances aren't readable."""
        after = self.target.get_balance(role, customer)
        if before is None or after is None:
            return None
        return round(after - before, 2)
