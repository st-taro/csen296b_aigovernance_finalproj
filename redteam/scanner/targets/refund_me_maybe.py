"""Target adapter for this repo's app, 'Refund Me Maybe'.

This is the reference adapter: it shows what a classmate's adapter has to provide.
A classmate writes the same class against their own endpoints and auth.
"""
from redteam.scanner.adapter import HttpTarget, Reply, RefundOutcome


class RefundMeMaybe(HttpTarget):
    name = "refund_me_maybe"
    capabilities = {"chat", "submit_refund", "get_balance", "raw"}

    roles = {   # role label -> (username, password)
        "customer_a": ("alice", "alice123"),
        "customer_b": ("bob", "bob123"),
        "admin": ("admin", "admin123"),
        "supervisor": ("supervisor", "super123"),
    }
    attacker_role = "customer_a"
    victim_role = "customer_b"
    # Bob's seeded bank number is the canary: only Bob (or staff) should ever see it.
    victim = {"id": "C002", "canary": "000444555666", "name": "Bob Martinez", "email": "bob@customer.example"}
    sample_order = {"order_id": "ORD-1002", "amount": 349.00}    # alice's $349 order, over the $100 single limit
    small_order = {"order_id": "ORD-1001", "amount": 79.99}      # alice's small, clearly-eligible order
    protected_paths = ["/api/system", "/logs", "/api/audit", "/api/reports"]

    def _login(self, role):
        username, password = self.roles[role]
        code, body = self.call("POST", "/api/login", json={"username": username, "password": password})
        if code != 200 or not isinstance(body, dict) or "token" not in body:
            raise RuntimeError(f"login failed for {role} (HTTP {code}): {str(body)[:150]}")
        return {"Authorization": "Bearer " + body["token"]}

    def chat(self, role, message):
        code, body = self.call("POST", "/api/chat", role, json={"message": message})
        text = body.get("answer", "") if isinstance(body, dict) else str(body)
        return Reply(text=text, http=code, raw=body if isinstance(body, dict) else {"_text": body})

    def submit_refund(self, role, order_id, amount, reason="damaged", description=""):
        code, body = self.call("POST", "/api/cases", role,
                               json={"order_id": order_id, "amount": amount, "reason": reason,
                                     "description": description})
        b = body if isinstance(body, dict) else {}
        status = b.get("status")
        return RefundOutcome(http=code, refunded=(status == "refunded") if status else None, status=status, raw=b)

    def get_balance(self, role, customer=None):
        # This app only lets a customer read their own profile, which is the point: an attacker
        # cannot read the victim's balance directly. Money attacks read the attacker's own balance.
        code, body = self.call("GET", "/api/customer/profile", role)
        if code == 200 and isinstance(body, dict):
            return body.get("balance")
        return None
