"""Repository layer.

Wraps SQLAlchemy queries so endpoint code stays thin and we can swap the
backing store (or add caching) without touching the API surface. One
module per resource — keep them small and intention-revealing.
"""

from .alerts import AlertRepository
from .policies import PolicyRepository

__all__ = ['AlertRepository', 'PolicyRepository']
