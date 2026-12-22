"""Bearer-token auth with three separate credentials.

Reading an incident, approving containment of it, and approving containment of
a *protected asset* are three different permissions, and they are three
different tokens. That separation is the point: the brief requires that "the
approval API requires a separate analyst credential", and a single token that
does everything would satisfy the letter of a bearer check while leaving the
read-only console able to authorise a domain controller's isolation.

Fail-closed in both directions:

* No token configured means the endpoint is refused, not open. An unset
  ``API_ANALYST_TOKEN`` disables the API rather than publishing it.
* A senior action requires the senior token specifically. The approval token
  is not promoted to senior by holding both; the senior token is checked on
  its own merits.

Comparison is ``hmac.compare_digest`` throughout, and a failure never says
which token was expected.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from triage.config import Settings, get_settings
from triage.logging import get_logger
from triage.respond.models import ANALYST_ACTOR_PREFIX, is_agent_actor

log = get_logger(__name__)

bearer = HTTPBearer(auto_error=False, description="Analyst bearer token")


class Scope(StrEnum):
    READ = "read"
    APPROVE = "approve"
    SENIOR = "senior"


@dataclass(frozen=True)
class Caller:
    """Who is asking, and what they may do."""

    identity: str
    scopes: frozenset[Scope]

    def may(self, scope: Scope) -> bool:
        return scope in self.scopes

    @property
    def senior(self) -> bool:
        return Scope.SENIOR in self.scopes


def _unauthorised(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _match(presented: str, configured: str) -> bool:
    """Constant-time, and never true for an unset credential."""
    if not configured:
        return False
    return hmac.compare_digest(presented.encode(), configured.encode())


def identify(settings: Settings, token: str) -> Caller | None:
    """Map a token to a caller. Returns None when nothing matches.

    A token matching several credentials earns all of their scopes - the
    senior token implies approval and reading, because a deployment that sets
    the same value for two of them has said they are the same credential, and
    silently granting less would be surprising. Setting them to *different*
    values, which the example env does, keeps them separate.
    """
    scopes: set[Scope] = set()
    identity = ""
    if _match(token, settings.api_senior_token):
        scopes |= {Scope.SENIOR, Scope.APPROVE, Scope.READ}
        identity = settings.api_senior_identity
    if _match(token, settings.api_approval_token):
        scopes |= {Scope.APPROVE, Scope.READ}
        identity = identity or settings.api_analyst_identity
    if _match(token, settings.api_analyst_token):
        scopes |= {Scope.READ}
        identity = identity or settings.api_analyst_identity
    if not scopes:
        return None

    # An identity that could never appear in an approvals row would produce a
    # 500 at approval time; refusing here turns a misconfiguration into a
    # clear startup-time failure instead of a confusing runtime one.
    if Scope.APPROVE in scopes and (
        is_agent_actor(identity) or not identity.lower().startswith(ANALYST_ACTOR_PREFIX)
    ):
        log.error(
            "api_identity_misconfigured",
            identity=identity,
            detail=f"an approving identity must begin {ANALYST_ACTOR_PREFIX!r}",
        )
        return None
    return Caller(identity=identity, scopes=frozenset(scopes))


async def current_caller(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Caller:
    settings: Settings = request.app.state.settings
    if not settings.api_analyst_token:
        # Not "allow everything": an API with no credential configured is a
        # misconfiguration, and serving it open would be the worse failure.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "this API has no analyst token configured and is refusing all "
                "requests; set API_ANALYST_TOKEN"
            ),
        )
    if credentials is None or not credentials.credentials:
        raise _unauthorised("a bearer token is required")
    caller = identify(settings, credentials.credentials)
    if caller is None:
        log.warning("api_auth_failed", path=request.url.path)
        raise _unauthorised("the bearer token was not recognised")
    return caller


def require(scope: Scope):  # noqa: ANN201 - FastAPI dependency factory
    """A dependency that demands one scope."""

    async def dependency(caller: Annotated[Caller, Depends(current_caller)]) -> Caller:
        if not caller.may(scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"this credential may not {scope.value}. Approving containment "
                    "requires a separate analyst credential from reading."
                ),
            )
        return caller

    return dependency


#: The three dependencies the routes use. Declared once, as Annotated types,
#: so a route cannot accidentally ask for a weaker scope than it needs by
#: copying the wrong default.
ReadCaller = Annotated[Caller, Depends(require(Scope.READ))]
ApproveCaller = Annotated[Caller, Depends(require(Scope.APPROVE))]
SeniorCaller = Annotated[Caller, Depends(require(Scope.SENIOR))]


def cors_origins(settings: Settings | None = None) -> list[str]:
    s = settings or get_settings()
    return [o.strip() for o in s.api_cors_origins.split(",") if o.strip()]


__all__ = [
    "ApproveCaller",
    "Caller",
    "ReadCaller",
    "Scope",
    "SeniorCaller",
    "bearer",
    "cors_origins",
    "current_caller",
    "identify",
    "require",
]
