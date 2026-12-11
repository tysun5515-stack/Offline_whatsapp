"""Reject DNS-rebinding and cross-site requests to the local analyzer.

The app has no login: it trusts whoever can reach 127.0.0.1. Two browser
attacks can reach it anyway:
- DNS rebinding: an attacker's domain re-resolves to 127.0.0.1, and the page
  reads evidence through it. The Host header still names the attacker's
  domain, so only local host names are accepted.
- Cross-site requests: any open web page can POST to localhost, for example
  to /api/reset/all. Browsers send an Origin header (or at least a Referer) on
  such requests, so a state-changing request whose Origin or Referer is
  another site is refused. Tools like curl send neither and stay usable.
"""
import os
from urllib.parse import urlsplit

from flask import abort, request

_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def _allowed_hosts():
    configured = os.environ.get("WA_ALLOWED_HOSTS", "")
    extra = {h.strip().lower() for h in configured.split(",") if h.strip()}
    return {"localhost", "127.0.0.1", "::1"} | extra


def install_request_guard(app) -> None:
    allowed = _allowed_hosts()

    @app.before_request
    def _guard():
        hostname = urlsplit("//" + (request.host or "")).hostname
        if hostname not in allowed:
            abort(400, "Unrecognised Host header.")
        if request.method in _SAFE_METHODS:
            return None
        source = request.headers.get("Origin") or request.headers.get("Referer")
        if source is not None and urlsplit(source).netloc.lower() != request.host.lower():
            abort(403, "Cross-site request refused.")
        return None
