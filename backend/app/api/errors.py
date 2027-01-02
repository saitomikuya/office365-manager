"""Preserve upstream throttling across the admin API boundary."""
from fastapi import HTTPException

from app.services.graph_client import GraphAPIError


def graph_error(exc: GraphAPIError, fallback: int = 502) -> HTTPException:
    if exc.status_code == 429:
        return HTTPException(429, exc.message, headers={"Retry-After": str(max(1, exc.retry_after))})
    return HTTPException(fallback, exc.message)
