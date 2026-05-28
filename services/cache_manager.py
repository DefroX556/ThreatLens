"""TTL-based cache manager for API responses."""

import time
import threading
from functools import wraps


class CacheManager:
    """Thread-safe TTL cache with manual invalidation support."""

    def __init__(self):
        self._store = {}
        self._lock = threading.Lock()

    def get(self, key):
        """Get cached value if not expired. Returns None if miss."""
        with self._lock:
            if key in self._store:
                entry = self._store[key]
                if time.time() < entry["expires"]:
                    return entry["value"]
                else:
                    del self._store[key]
        return None

    def set(self, key, value, ttl):
        """Cache a value with TTL in seconds."""
        with self._lock:
            self._store[key] = {
                "value": value,
                "expires": time.time() + ttl,
                "created": time.time(),
            }

    def invalidate(self, key):
        """Remove a specific cache entry."""
        with self._lock:
            self._store.pop(key, None)

    def clear(self):
        """Clear all cache entries."""
        with self._lock:
            self._store.clear()

    def stats(self):
        """Return cache statistics."""
        with self._lock:
            now = time.time()
            total = len(self._store)
            active = sum(1 for e in self._store.values() if now < e["expires"])
            return {"total_entries": total, "active_entries": active, "expired": total - active}


def cached(cache_instance, key_func, ttl):
    """Decorator for caching function results."""
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            cache_key = key_func(*args, **kwargs)
            result = cache_instance.get(cache_key)
            if result is not None:
                return result
            result = func(*args, **kwargs)
            if result is not None:
                cache_instance.set(cache_key, result, ttl)
            return result
        return wrapper
    return decorator


# Global cache instance
cache = CacheManager()
