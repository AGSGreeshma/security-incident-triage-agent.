"""Capability tokens: the thing a tool demands before it does anything real.

A tool in this system runs in dry-run mode unless it is handed a token. The
token is not a flag the caller sets - it is an HMAC that only the executor can
produce, and only after it has found a valid, unexpired, unused approval for
the exact plan hash it is about to run.

Why a signed token rather than `execute=True`:

A boolean is forgeable by anyone who can call the function, including the
model, including a bug, including a future caller who reads the signature and
thinks they know what they are doing. A token binds the permission to a
specific plan, a specific action within it, a specific approval, and a
deadline. A tool verifying one is not trusting its caller; it is checking a
fact about the world.

The token covers the action's *arguments*, not just its index. An approval for
"block 185.220.101.47" must not authorise "block 10.0.0.1" because both happen
to be action 0 of some plan.

The signing secret lives in settings and never appears in a token, a log, an
audit payload or an error message. A token is useless without it, which is why
the secret is the one piece of this that must not be in the repo.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from triage.audit.chain import canonical_json

#: Tokens live for as long as one execution plausibly takes, not as long as
#: the approval. An approval is permission to start; a token is permission to
#: finish, and a token found in a log an hour later must already be useless.
DEFAULT_TOKEN_TTL_SECONDS = 120

TOKEN_VERSION = "v1"


class CapabilityError(PermissionError):
    """A tool was asked to act without valid authority."""


@dataclass(frozen=True, slots=True)
class CapabilityToken:
    """Permission to run one action, once.

    Carries no secret. Everything in it is already known to anyone holding the
    plan; the signature is what makes it unforgeable.
    """

    plan_hash: str
    action_index: int
    action_digest: str
    approval_id: str
    expires_at: datetime
    nonce: str
    signature: str

    def payload(self) -> dict[str, Any]:
        """Exactly what the signature covers."""
        return {
            "version": TOKEN_VERSION,
            "plan_hash": self.plan_hash,
            "action_index": self.action_index,
            "action_digest": self.action_digest,
            "approval_id": self.approval_id,
            "expires_at": self.expires_at,
            "nonce": self.nonce,
        }

    @property
    def expired(self) -> bool:
        return datetime.now(tz=UTC) >= self.expires_at

    def redacted(self) -> dict[str, Any]:
        """Safe to log or audit: identifies the token, cannot replay it."""
        return {
            "plan_hash": self.plan_hash,
            "action_index": self.action_index,
            "approval_id": self.approval_id,
            "expires_at": self.expires_at.isoformat(),
            "signature_prefix": self.signature[:12],
        }


def action_digest(tool: str, arguments: Any) -> str:
    """A stable digest of what an action would do.

    Binds a token to the arguments, so an approved "block this IP" cannot be
    redirected at a different IP by editing the plan after approval.
    """
    return hashlib.sha256(
        canonical_json({"tool": tool, "arguments": arguments}).encode()
    ).hexdigest()


class CapabilityIssuer:
    """Mints and verifies tokens. Only the executor should hold one.

    ``verify`` is deliberately strict about every field rather than only the
    signature: a token can be perfectly signed and still be the wrong token.
    """

    def __init__(self, secret: str, *, ttl_seconds: int = DEFAULT_TOKEN_TTL_SECONDS) -> None:
        if not secret:
            raise CapabilityError(
                "a capability signing secret is required; set RESPONSE_SIGNING_KEY. "
                "Without one, any caller could mint its own authority."
            )
        self._secret = secret.encode()
        self.ttl_seconds = ttl_seconds

    def _sign(self, payload: dict[str, Any]) -> str:
        return hmac.new(
            self._secret, canonical_json(payload).encode(), hashlib.sha256
        ).hexdigest()

    def mint(
        self,
        *,
        plan_hash: str,
        action_index: int,
        tool: str,
        arguments: Any,
        approval_id: str,
        ttl_seconds: int | None = None,
    ) -> CapabilityToken:
        expires = datetime.now(tz=UTC) + timedelta(
            seconds=ttl_seconds if ttl_seconds is not None else self.ttl_seconds
        )
        unsigned = {
            "version": TOKEN_VERSION,
            "plan_hash": plan_hash,
            "action_index": action_index,
            "action_digest": action_digest(tool, arguments),
            "approval_id": approval_id,
            "expires_at": expires,
            "nonce": secrets.token_hex(8),
        }
        return CapabilityToken(
            plan_hash=plan_hash,
            action_index=action_index,
            action_digest=unsigned["action_digest"],
            approval_id=approval_id,
            expires_at=expires,
            nonce=unsigned["nonce"],
            signature=self._sign(unsigned),
        )

    def verify(
        self,
        token: CapabilityToken | None,
        *,
        plan_hash: str,
        action_index: int,
        tool: str,
        arguments: Any,
    ) -> None:
        """Raise unless this token authorises exactly this action, right now."""
        if token is None:
            raise CapabilityError("no capability token: this tool runs dry-run only")

        expected = self._sign(token.payload())
        # Constant-time: a timing oracle on an HMAC comparison is how a forged
        # token gets built one byte at a time.
        if not hmac.compare_digest(expected, token.signature):
            raise CapabilityError("capability token signature does not verify")

        if token.expired:
            raise CapabilityError(
                f"capability token expired at {token.expires_at.isoformat()}"
            )
        if token.plan_hash != plan_hash:
            raise CapabilityError(
                f"capability token is for plan {token.plan_hash[:12]}..., "
                f"not {plan_hash[:12]}..."
            )
        if token.action_index != action_index:
            raise CapabilityError(
                f"capability token is for action {token.action_index}, not {action_index}"
            )

        expected_digest = action_digest(tool, arguments)
        if not hmac.compare_digest(expected_digest, token.action_digest):
            raise CapabilityError(
                "capability token does not cover these arguments: the action was "
                "changed after the token was minted"
            )
