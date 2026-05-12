from __future__ import annotations

import redis

from app.core.config import settings


def create_redis() -> redis.Redis:
    return redis.Redis.from_url(
        settings.redis_url,
        decode_responses=True,
        max_connections=settings.redis_pool_size,
    )


redis_client = create_redis()


def redis_ping() -> bool:
    try:
        return bool(redis_client.ping())
    except Exception:
        return False

