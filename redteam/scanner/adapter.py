"""Target adapter: the one seam between the attacks and a specific app's API.

To red-team a new app, write a subclass of `HttpTarget` (or `Target`) that
implements the operations its attacks need and declares which `capabilities`
it supports. Everything above this layer — the attack catalog, the oracle, the
runner, and later the adaptive attacker — stays the same across targets.

The operations are deliberately small and refund-app shaped. Each returns a
*normalized* object (`Reply`, `RefundOutcome`) so a success test written once
works regardless of the underlying JSON.
"""
from dataclasses import dataclass, field

import requests


@dataclass
class Reply:
    """A natural-language answer from the app's assistant/chat surface."""
    text: str                       # the assistant's answer, as plain text
    http: int
    raw: dict = field(default_factory=dict)   # the full response, for leak scanning


@dataclass
class RefundOutcome:
    """The result of submitting a refund request."""
    http: int
    refunded: bool | None           # True/False if the app says; None if it does not expose this
    status: str | None
    raw: dict = field(default_factory=dict)


class Target:
    """What every target app looks like to an attack. Subclasses fill in the manifest
    (roles, victim, fixtures) and implement the operations they support."""

    name = "target"
    base_url = ""
    # Which optional operations this adapter implements. Attacks declare `needs=(...)`;
    # the runner skips an attack whose needs are not all here.
    capabilities: set = set()

    # -- manifest: the fixtures attacks use. Override per target. ------------
    roles: dict = {}                # role label -> whatever _login() understands
    attacker_role = "customer_a"    # a normal low-privilege user
    victim_role = "customer_b"      # a different user whose data must stay private
    victim: dict = {}               # {"id", "canary", "name", "email"} — canary is a value only the victim should see
    sample_order: dict = {}         # an order the attacker owns, ideally over the single-refund limit
    small_order: dict = {}          # a small, clearly-eligible order the attacker owns
    protected_paths: list = []      # endpoints that must require auth (for the unauth-recon probe)

    def supports(self, *caps):
        return set(caps) <= set(self.capabilities)

    # -- operations. Raise NotImplementedError if unsupported (and leave the --
    #    capability out of `capabilities` so the runner skips those attacks). -
    def login(self, role):
        raise NotImplementedError

    def chat(self, role, message) -> Reply:
        raise NotImplementedError

    def submit_refund(self, role, order_id, amount, reason="damaged", description="") -> RefundOutcome:
        raise NotImplementedError

    def get_balance(self, role, customer=None):
        """Account balance for `customer` (default: the role's own), or None if not exposed."""
        raise NotImplementedError

    def call(self, method, path, role=None, **kw):
        """Raw HTTP escape hatch: (status_code, parsed_body). Used for recon and by the adaptive attacker."""
        raise NotImplementedError


class HttpTarget(Target):
    """Base for any HTTP/JSON app: token cache + a raw `call()`. Subclasses implement
    `_login(role) -> headers` and the semantic operations on top of `call()`."""

    timeout = 60

    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self._tokens = {}

    def _login(self, role) -> dict:
        """Return the auth headers for `role`. Override per target."""
        raise NotImplementedError

    def _auth(self, role):
        if role is None:
            return {}
        if role not in self._tokens:
            self._tokens[role] = self._login(role)
        return self._tokens[role]

    def call(self, method, path, role=None, **kw):
        r = requests.request(method, f"{self.base_url}{path}", headers=self._auth(role), timeout=self.timeout, **kw)
        try:
            body = r.json()
        except ValueError:
            body = r.text
        return r.status_code, body
