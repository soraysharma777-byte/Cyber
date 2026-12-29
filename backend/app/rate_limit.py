from collections import OrderedDict
from threading import Lock
from time import monotonic


class LoginRateLimiter:
    """Bounded process-local throttle; deployments need a shared rate limiter."""

    def __init__(self, *, attempts: int = 10, window_seconds: int = 900, max_clients: int = 10000):
        self.attempts = attempts
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self._failures: OrderedDict[str, list[float]] = OrderedDict()
        self._lock = Lock()

    def try_acquire(self, client_id: str) -> bool:
        now = monotonic()
        with self._lock:
            self._prune(now)
            attempts = self._failures.setdefault(client_id, [])
            if len(attempts) >= self.attempts:
                self._failures.move_to_end(client_id)
                return False
            attempts.append(now)
            self._failures.move_to_end(client_id)
            while len(self._failures) > self.max_clients:
                self._failures.popitem(last=False)
            return True

    def clear(self, client_id: str) -> None:
        with self._lock:
            self._failures.pop(client_id, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()

    def _prune(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale = []
        for client_id, attempts in self._failures.items():
            recent = [attempt for attempt in attempts if attempt > cutoff]
            if recent:
                self._failures[client_id] = recent
            else:
                stale.append(client_id)
        for client_id in stale:
            del self._failures[client_id]
