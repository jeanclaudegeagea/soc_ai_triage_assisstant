"""
API authentication and abuse controls.

Every /api/chat route costs LLM tokens, so the API fails closed: if
SOC_API_KEY is not configured, requests are refused rather than served
anonymously.
"""

import hmac
import os
import threading
import time
from collections import defaultdict, deque

from fastapi import Depends, Header, HTTPException, Request


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


MAX_LOG_CHARS = _int_env("MAX_LOG_CHARS", 500_000)
MAX_QUESTION_CHARS = _int_env("MAX_QUESTION_CHARS", 2_000)


def require_api_key(x_api_key: str | None = Header(default=None)) -> str:
    expected = os.getenv("SOC_API_KEY", "")
    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Server is not configured: set SOC_API_KEY to enable the API.",
        )
    if not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid or missing API key.")
    return x_api_key


class RateLimiter:
    """In-memory sliding-window limiter keyed by client address."""

    def __init__(self, env_name: str, default_per_minute: int):
        self.env_name = env_name
        self.default = default_per_minute
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    @property
    def limit(self) -> int:
        return _int_env(self.env_name, self.default)

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def __call__(self, request: Request) -> None:
        limit = self.limit
        if limit <= 0:
            return
        key = request.client.host if request.client else "unknown"
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] > 60:
                hits.popleft()
            if len(hits) >= limit:
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded. Try again in a minute.",
                )
            hits.append(now)


analyze_rate_limit = RateLimiter("ANALYZE_RATE_LIMIT_PER_MINUTE", 5)
ask_rate_limit = RateLimiter("ASK_RATE_LIMIT_PER_MINUTE", 30)
pdf_rate_limit = RateLimiter("PDF_RATE_LIMIT_PER_MINUTE", 30)

authenticated = [Depends(require_api_key)]
