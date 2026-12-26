import threading
import time
from datetime import timedelta
from functools import lru_cache
from redis import Redis
from redis.exceptions import RedisError
from django.conf import settings
from django.db import connection as database, DatabaseError, transaction
from django.utils import timezone
from .security import Failure, mac

_lock = threading.Lock()
_local = {}
_next_cleanup = 0
SCRIPT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return n
"""

@lru_cache(maxsize=4)
def connection(url): return Redis.from_url(url, socket_timeout=1, socket_connect_timeout=1, decode_responses=True)


def backend():
    configured = settings.RATE_LIMIT_BACKEND
    if configured != 'auto': return configured
    if settings.REDIS_URL: return 'redis'
    return 'database' if settings.PRODUCTION else 'local'


def _cleanup_database(now):
    """Bounded opportunistic cleanup; no extra scheduler/service is needed."""
    global _next_cleanup
    with _lock:
        if time.monotonic() < _next_cleanup: return
        _next_cleanup = time.monotonic() + 5
    from .models import RateBucket
    try:
        with transaction.atomic():
            expired = RateBucket.objects.filter(expires_at__lt=now).order_by('expires_at', 'key').values('pk')[:500]
            RateBucket.objects.filter(pk__in=expired).delete()
    except DatabaseError:
        # The counter already committed. Cleanup is not part of the authorization decision.
        pass


def _database_count(key, seconds):
    from .models import RateBucket
    now = timezone.now()
    table = database.ops.quote_name(RateBucket._meta.db_table)
    expiry = database.ops.adapt_datetimefield_value(now + timedelta(seconds=seconds + 1))
    try:
        with transaction.atomic():
            with database.cursor() as cursor:
                # Atomic upsert serializes increments across threads, processes and replicas.
                cursor.execute(f'INSERT INTO {table} (key, count, expires_at) VALUES (%s, 1, %s) '
                    f'ON CONFLICT (key) DO UPDATE SET count = {table}.count + 1 RETURNING count', [key, expiry])
                count = cursor.fetchone()[0]
    except DatabaseError:
        raise Failure('rate_store_unavailable', 503) from None
    _cleanup_database(now)
    return count


def limit(namespace, identity, maximum, seconds=60):
    bucket = int(time.time()) // seconds
    key = f'limit:{namespace}:{bucket}:{mac(str(identity), settings.AUDIT_PEPPER)}'
    selected = backend()
    if selected == 'redis':
        try: count = int(connection(settings.REDIS_URL).eval(SCRIPT, 1, key, seconds + 1))
        except RedisError: raise Failure('rate_store_unavailable', 503) from None
    elif selected == 'database':
        count = _database_count(key, seconds)
    elif selected == 'local' and not settings.PRODUCTION:
        with _lock:
            now = time.monotonic()
            for stale in [k for k, v in _local.items() if v[1] < now]: _local.pop(stale)
            count, _ = _local.get(key, (0, now + seconds + 1))
            count += 1
            _local[key] = (count, now + seconds + 1)
    else: raise Failure('rate_store_unavailable', 503)
    if count > maximum: raise Failure('rate_limited', 429)


def clear_local():
    global _next_cleanup
    with _lock:
        _local.clear()
        _next_cleanup = 0
