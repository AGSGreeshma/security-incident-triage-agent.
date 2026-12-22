"""Run the console API.

    python -m triage.api                      # 127.0.0.1:8080
    python -m triage.api --host 0.0.0.0 --port 8080 --reload

Refuses to start without API_ANALYST_TOKEN. An analyst console served without
a credential is worse than no console, and defaulting one would be a secret in
the source tree.

The server is built and run on a loop this module creates, rather than handed
to ``uvicorn.run``. ``uvicorn.run`` installs its own event loop, which on
Windows undoes the selector policy psycopg needs (D34) - every request then
fails with ``DatabaseUnavailable: InterfaceError`` from a server that started
perfectly well. ``--reload`` is the exception: it re-executes this module in a
child process, so it has to go through ``uvicorn.run``.
"""

from __future__ import annotations

import argparse
import sys

import uvicorn

from triage.config import get_settings
from triage.db.pool import configure_event_loop, run


def main(argv: list[str] | None = None) -> int:
    configure_event_loop()
    settings = get_settings()
    parser = argparse.ArgumentParser(prog="python -m triage.api")
    parser.add_argument("--host", default=settings.api_host)
    parser.add_argument("--port", type=int, default=settings.api_port)
    parser.add_argument("--reload", action="store_true")
    args = parser.parse_args(argv)

    if not settings.api_analyst_token:
        print(
            "API_ANALYST_TOKEN is not set. Refusing to serve the console API "
            "without a credential; see .env.example.",
            file=sys.stderr,
        )
        return 2
    missing = [
        name
        for name, value in (
            ("API_APPROVAL_TOKEN", settings.api_approval_token),
            ("API_SENIOR_TOKEN", settings.api_senior_token),
        )
        if not value
    ]
    if missing:
        print(
            f"warning: {', '.join(missing)} not set; those scopes are unavailable "
            "and approval endpoints will refuse every caller.",
            file=sys.stderr,
        )

    if args.reload:
        # The reloader re-executes this module per change, so the loop setup
        # above runs again in each child.
        uvicorn.run(
            "triage.api.app:create_app",
            factory=True,
            host=args.host,
            port=args.port,
            reload=True,
            log_config=None,
        )
        return 0

    config = uvicorn.Config(
        "triage.api.app:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        log_config=None,
        # Never uvloop: psycopg needs the selector loop on Windows, and this
        # has to behave the same on every developer's machine.
        loop="asyncio",
    )
    run(uvicorn.Server(config).serve())
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
