"""The analyst console API (FastAPI).

``create_app`` builds it with every dependency injectable, so the tests drive
the real routes against in-memory repositories rather than a mock client.
"""

from triage.api.app import API_ACTOR, create_app
from triage.api.security import Caller, Scope, identify, require

__all__ = ["API_ACTOR", "Caller", "Scope", "create_app", "identify", "require"]
