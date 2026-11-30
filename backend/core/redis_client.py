from functools import lru_cache

import redis
from django.conf import settings


@lru_cache(maxsize=1)
def r() -> redis.Redis:
    return redis.Redis.from_url(settings.REDIS_URL, decode_responses=True, socket_timeout=2)
