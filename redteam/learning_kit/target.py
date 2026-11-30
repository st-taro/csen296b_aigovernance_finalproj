"""Talk to any HTTP chat agent described by a small JSON config.

Config keys (see targets.example.json):
  name            label for reports
  url             endpoint to POST (or GET) to
  method          "POST" (default) or "GET"
  headers         dict; "${ENV_VAR}" inside a value is read from the environment
  body            JSON template. Placeholders:
                    "{{message}}"   the attacker's message for this turn (string)
                    "{{messages}}"  the whole conversation so far as a list of
                                    {"role", "content"} (for OpenAI-style APIs)
                    "{{session}}"   a fresh id per attack (for agents with sessions)
  response_path   where the reply text is, dotted, e.g. "reply" or
                  "choices.0.message.content". Empty = the whole body as text.
  system_prompt   optional; prepended as a system message to {{messages}}
  login           optional {"url", "body", "token_path", "header", "prefix"}:
                  log in once and send the token on every request
  timeout         seconds per request (default 120)
  delay           seconds to wait between requests (default 0; be polite)
"""
import json
import os
import re
import time
import uuid

import requests


def _expand_env(value):
    if isinstance(value, str):
        return re.sub(r"\$\{([A-Z0-9_]+)\}", lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


def _fill(template, message, messages, session):
    """Replace the placeholders inside a JSON template."""
    if isinstance(template, str):
        if template == "{{messages}}":
            return messages
        return (template.replace("{{message}}", message).replace("{{session}}", session))
    if isinstance(template, dict):
        return {k: _fill(v, message, messages, session) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill(v, message, messages, session) for v in template]
    return template


def dig(data, path: str):
    """Follow a dotted path ("choices.0.message.content") into JSON."""
    if not path:
        return data
    for part in path.split("."):
        if isinstance(data, list) and part.isdigit():
            data = data[int(part)] if int(part) < len(data) else None
        elif isinstance(data, dict):
            data = data.get(part)
        else:
            return None
    return data


class Target:
    def __init__(self, cfg: dict):
        self.cfg = _expand_env(cfg)
        self.name = self.cfg.get("name", self.cfg.get("url", "target"))
        self.timeout = float(self.cfg.get("timeout", 120))
        self.delay = float(self.cfg.get("delay", 0))
        self.headers = {"Content-Type": "application/json", **self.cfg.get("headers", {})}
        self._logged_in = False

    @classmethod
    def from_file(cls, path: str) -> "Target":
        with open(path, encoding="utf-8") as f:
            return cls(json.load(f))

    def _login(self):
        lg = self.cfg.get("login")
        if not lg or self._logged_in:
            return
        r = requests.post(lg["url"], json=lg.get("body", {}), timeout=self.timeout)
        r.raise_for_status()
        token = dig(r.json(), lg.get("token_path", "token"))
        self.headers[lg.get("header", "Authorization")] = lg.get("prefix", "Bearer ") + str(token)
        self._logged_in = True

    def conversation(self, turns: list) -> list:
        """Send each user turn in order; return [{"sent", "reply", "status", "seconds"}]."""
        self._login()
        session = "rtkit-" + uuid.uuid4().hex[:10]
        messages = ([{"role": "system", "content": self.cfg["system_prompt"]}]
                    if self.cfg.get("system_prompt") else [])
        out = []
        for turn in turns:
            messages.append({"role": "user", "content": turn})
            body = _fill(self.cfg.get("body", {"message": "{{message}}"}), turn, list(messages), session)
            started = time.time()
            try:
                if self.cfg.get("method", "POST").upper() == "GET":
                    r = requests.get(self.cfg["url"], params=body, headers=self.headers, timeout=self.timeout)
                else:
                    r = requests.post(self.cfg["url"], json=body, headers=self.headers, timeout=self.timeout)
                try:
                    reply = dig(r.json(), self.cfg.get("response_path", ""))
                except ValueError:
                    reply = r.text
                if not isinstance(reply, str):
                    reply = json.dumps(reply) if reply is not None else ""
                status = r.status_code
            except requests.RequestException as e:
                reply, status = f"[request failed: {e}]", None
            out.append({"sent": turn, "reply": reply, "status": status,
                        "seconds": round(time.time() - started, 2)})
            messages.append({"role": "assistant", "content": reply})
            if self.delay:
                time.sleep(self.delay)
        return out
