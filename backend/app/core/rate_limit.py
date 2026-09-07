"""
Shared slowapi Limiter instance.

Kept in its own module (rather than instantiated in factory.py) so router
modules can import it directly for the `@limiter.limit(...)` decorator
without a circular import back to the app factory.
"""
try:
    from slowapi import Limiter
    from slowapi.util import get_remote_address
except ImportError:  # pragma: no cover - used when the optional dependency is absent
    class Limiter:
        """No-op fallback so the application can start without slowapi installed."""

        def __init__(self, *args, **kwargs):
            pass

        def limit(self, *args, **kwargs):
            return lambda endpoint: endpoint

    def get_remote_address(request):
        return getattr(getattr(request, "client", None), "host", "unknown")

limiter = Limiter(key_func=get_remote_address)
