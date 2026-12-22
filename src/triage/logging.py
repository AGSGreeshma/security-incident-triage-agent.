"""Structured logging. JSON in containers, human-readable on a TTY.

**Everything goes to stderr.** structlog's default factory prints to stdout,
which is wrong twice over: stdout is for a program's output, not its
diagnostics, and the MCP servers in this repo speak JSON-RPC over stdout. A
log line on that stream is a protocol frame the peer cannot parse. The intel
server was doing exactly that - the client tolerated the garbage, so it looked
like it worked.
"""

from __future__ import annotations

import logging
import sys

import structlog

_configured = False


def configure_logging(level: str = "INFO", *, force_json: bool | None = None) -> None:
    global _configured
    if _configured:
        return

    use_json = not sys.stderr.isatty() if force_json is None else force_json
    renderer = (
        structlog.processors.JSONRenderer()
        if use_json
        else structlog.dev.ConsoleRenderer(colors=False)
    )

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stderr,
        level=getattr(logging, level.upper(), logging.INFO),
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(
            getattr(logging, level.upper(), logging.INFO)
        ),
        # Not the default PrintLoggerFactory(), which writes to stdout.
        logger_factory=structlog.PrintLoggerFactory(file=sys.stderr),
        cache_logger_on_first_use=True,
    )
    _configured = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
