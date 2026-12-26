import ipaddress
import json
import requests
from django.conf import settings
from django.utils import timezone
from redis.exceptions import RedisError
from .rate import connection
from .security import Failure, audit, mac


def intelligence(ip):
    """IPinfo Custom API privacy endpoint; never send license/device data."""
    if not settings.IPINFO_TOKEN or not ipaddress.ip_address(ip).is_global: return {}
    cache_key = 'risk:' + mac(ip, settings.AUDIT_PEPPER)
    cache = connection(settings.REDIS_URL) if settings.REDIS_URL else None
    if cache:
        try:
            cached = cache.get(cache_key)
            if cached: return json.loads(cached)
        except (RedisError, ValueError): pass
    try:
        with requests.get(f'https://ipinfo.io/{ip}/privacy',
                          headers={'Authorization': f'Bearer {settings.IPINFO_TOKEN}'},
                          timeout=(1, 2), stream=True, allow_redirects=False) as response:
            response.raise_for_status()
            body = b''
            for chunk in response.iter_content(4096):
                body += chunk
                if len(body) > 16384: raise ValueError('oversized intelligence response')
            data = json.loads(body)
            if not isinstance(data,dict) or any(type(data.get(k)) is not bool for k in ('vpn','proxy','tor','hosting')):
                raise ValueError('invalid intelligence schema')
            flags = {k: data.get(k) is True for k in ('vpn', 'proxy', 'tor', 'hosting', 'relay')}
            flags['warp'] = str(data.get('service', '')).casefold() in settings.WARP_PROVIDER_NAMES
    except (requests.RequestException, ValueError, TypeError, AttributeError):
        raise Failure('network_intelligence_unavailable', 503) from None
    if cache:
        try: cache.setex(cache_key, 900, json.dumps(flags))
        except RedisError: pass
    return flags


def assess(license, ip):
    if settings.NETWORK_MODE == 'off': return
    if license.network_override_until and license.network_override_until > timezone.now(): return
    try: flags = intelligence(ip)
    except Failure:
        audit('network.outage', target=license.pk, ip=ip, mode=settings.NETWORK_OUTAGE)
        if settings.NETWORK_OUTAGE == 'deny': raise
        return
    marked = [k for k, v in flags.items() if v and k != 'warp']
    if marked: audit('network.signal', target=license.pk, ip=ip, flags=marked, mode=settings.NETWORK_MODE)
    # Consumer WARP is permitted as a transport, never granted identity or bypass of velocity checks.
    blocked = any(flags.get(flag) for flag in settings.NETWORK_DENY_FLAGS) and not flags.get('warp')
    if blocked and settings.NETWORK_MODE == 'enforce': raise Failure('network_restricted', 403)
