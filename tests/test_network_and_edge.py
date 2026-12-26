from unittest.mock import Mock
import pytest
import requests
from django.test import RequestFactory
from django.http import JsonResponse
from licensing.middleware import EdgeMiddleware
from licensing.network import assess,intelligence
from licensing.security import Failure
from licensing.rate import limit,connection
pytestmark=pytest.mark.django_db


def test_spoofed_headers_ignored_in_development(settings):
    settings.PRODUCTION=False
    request=RequestFactory().get('/',HTTP_X_FORWARDED_FOR='1.2.3.4',HTTP_CF_CONNECTING_IP='1.2.3.4')
    response=EdgeMiddleware(lambda r:JsonResponse({'ip':r.client_ip}))(request)
    assert b'127.0.0.1' in response.content


def test_production_does_not_trust_visitor_headers(settings):
    settings.PRODUCTION=True;settings.TRUSTED_PROXY_CIDRS=[]
    middleware=EdgeMiddleware(lambda r:JsonResponse({'ip':r.client_ip,'secure':r.is_secure()}))
    request=RequestFactory().get('/',HTTP_X_FORWARDED_FOR='1.2.3.4',HTTP_X_VERIFIED_CLIENT_IP='2.3.4.5',HTTP_X_FORWARDED_PROTO='http')
    response=middleware(request)
    assert b'127.0.0.1' in response.content and b'true' in response.content


def test_explicit_proxy_chain_ignores_spoofed_left_side(settings):
    settings.TRUSTED_PROXY_CIDRS=['10.1.0.0/24']
    middleware=EdgeMiddleware(lambda r:JsonResponse({'ip':r.client_ip}))
    request=RequestFactory().get('/',REMOTE_ADDR='10.1.0.2',HTTP_X_FORWARDED_FOR='1.2.3.4, 203.0.113.20')
    assert b'203.0.113.20' in middleware(request).content
    request=RequestFactory().get('/',REMOTE_ADDR='10.1.0.2',HTTP_X_FORWARDED_FOR='forged, 203.0.113.20')
    assert middleware(request).status_code==400


def test_network_outage_policies(settings,license_pair,monkeypatch):
    _,lic=license_pair;settings.NETWORK_MODE='enforce';settings.IPINFO_TOKEN='test'
    monkeypatch.setattr('licensing.network.requests.get',Mock(side_effect=requests.Timeout))
    settings.NETWORK_OUTAGE='allow';assess(lic,'8.8.8.8')
    settings.NETWORK_OUTAGE='deny'
    with pytest.raises(Failure,match='network_intelligence_unavailable'): assess(lic,'8.8.8.8')


def test_false_positive_warp_and_audited_override(settings,license_pair,monkeypatch):
    from django.utils import timezone
    from datetime import timedelta
    _,lic=license_pair;settings.NETWORK_MODE='enforce';settings.NETWORK_DENY_FLAGS=['vpn','proxy','tor','hosting']
    monkeypatch.setattr('licensing.network.intelligence',lambda ip:{'vpn':True,'hosting':True,'warp':True})
    assess(lic,'8.8.8.8')
    monkeypatch.setattr('licensing.network.intelligence',lambda ip:{'proxy':True})
    with pytest.raises(Failure,match='network_restricted'):assess(lic,'8.8.8.8')
    lic.network_override_until=timezone.now()+timedelta(hours=1);assess(lic,'8.8.8.8')


def test_local_rate_limit(settings):
    settings.RATE_LIMIT_BACKEND='local'
    for _ in range(3):limit('test','same',3)
    with pytest.raises(Failure,match='rate_limited'):limit('test','same',3)


@pytest.mark.redis
def test_multi_instance_rate_limit(settings):
    import os,uuid
    from redis import Redis
    url=os.getenv('TEST_REDIS_URL','')
    if not url:pytest.skip('TEST_REDIS_URL is required')
    settings.REDIS_URL=url
    settings.RATE_LIMIT_BACKEND='redis'
    identity=str(uuid.uuid4())
    limit('shared',identity,2)
    connection.cache_clear() # New client, representing another application instance.
    limit('shared',identity,2)
    with pytest.raises(Failure,match='rate_limited'):limit('shared',identity,2)


def test_rate_store_outage_fails_closed(settings,monkeypatch):
    from redis.exceptions import ConnectionError
    settings.REDIS_URL='redis://not-used:6379'
    settings.RATE_LIMIT_BACKEND='redis'
    monkeypatch.setattr('licensing.rate.connection',lambda u:Mock(eval=Mock(side_effect=ConnectionError)))
    with pytest.raises(Failure,match='rate_store_unavailable'):limit('shared','x',2)
