from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import Mock
import pytest
from django.db import OperationalError, close_old_connections, connection
from django.utils import timezone
from config.hosting import deployment_environment, public_settings
from licensing.models import RateBucket
from licensing.rate import backend, clear_local, limit
from licensing.security import Failure


def test_platform_origins_and_healthcheck_hosts():
    env = {'RAILWAY_SERVICE_ID': 'service', 'RAILWAY_PUBLIC_DOMAIN': 'aegis.up.railway.app'}
    assert deployment_environment(env) == 'production'
    assert public_settings(True, env) == ('https://aegis.up.railway.app',
        ['aegis.up.railway.app', 'healthcheck.railway.app'])
    env.update(PUBLIC_ORIGIN='https://keys.example.test', ALLOWED_HOSTS='keys.example.test')
    assert public_settings(True, env) == ('https://keys.example.test',
        ['keys.example.test', 'healthcheck.railway.app'])
    assert public_settings(True, {'RENDER_EXTERNAL_HOSTNAME': 'aegis.onrender.com'}) == (
        'https://aegis.onrender.com', ['aegis.onrender.com'])


def test_production_auto_selects_shared_backend(settings):
    settings.PRODUCTION = True
    settings.RATE_LIMIT_BACKEND = 'auto'
    settings.REDIS_URL = ''
    assert backend() == 'database'
    settings.REDIS_URL = 'redis://private:6379'
    assert backend() == 'redis'


def test_railway_startup_uses_small_workers_and_restricted_role(monkeypatch, settings):
    import os, runpy
    monkeypatch.delenv('APP_ENV', raising=False)
    monkeypatch.delenv('WEB_WORKERS', raising=False)
    monkeypatch.delenv('WEB_THREADS', raising=False)
    monkeypatch.setenv('RAILWAY_SERVICE_ID', 'service')
    monkeypatch.setenv('ROOT_SECRET', 'a'*48)
    monkeypatch.setenv('DATABASE_URL', 'postgresql://migration_owner:owner-secret@internal/licensing')
    captured = {}
    def execute(program, args):
        captured.update(args=args, url=os.environ['DATABASE_URL'], env=os.environ['APP_ENV'])
    monkeypatch.setattr('os.execvp', execute)
    runpy.run_path(str(settings.BASE_DIR/'scripts'/'start.py'), run_name='__main__')
    assert captured['env'] == 'production'
    assert 'licensing_runtime:' in captured['url'] and 'owner-secret' not in captured['url']
    args = captured['args']
    assert args[args.index('--workers')+1] == '1'
    assert args[args.index('--threads')+1] == '2'


@pytest.mark.django_db
def test_database_counter_survives_process_cache_reset_and_cleans_expired(settings):
    settings.RATE_LIMIT_BACKEND = 'database'
    RateBucket.objects.create(key='expired', count=1, expires_at=timezone.now()-timedelta(minutes=1))
    limit('test', 'customer-a', 2)
    assert not RateBucket.objects.filter(pk='expired').exists()
    clear_local()
    limit('test', 'customer-a', 2)
    with pytest.raises(Failure, match='rate_limited'):
        limit('test', 'customer-a', 2)
    limit('test', 'customer-b', 2)
    assert sorted(RateBucket.objects.values_list('count', flat=True)) == [1, 3]


@pytest.mark.django_db
def test_database_limit_outage_denies_request(settings, monkeypatch):
    settings.RATE_LIMIT_BACKEND = 'database'
    monkeypatch.setattr('licensing.rate.database.cursor', Mock(side_effect=OperationalError('unavailable')))
    with pytest.raises(Failure, match='rate_store_unavailable'):
        limit('test', 'customer', 2)


@pytest.mark.django_db
def test_database_limit_opens_new_fixed_window(settings, monkeypatch):
    settings.RATE_LIMIT_BACKEND = 'database'
    monkeypatch.setattr('licensing.rate.time.time', lambda: 120.0)
    limit('window', 'customer', 1)
    with pytest.raises(Failure, match='rate_limited'):
        limit('window', 'customer', 1)
    monkeypatch.setattr('licensing.rate.time.time', lambda: 180.0)
    limit('window', 'customer', 1)
    assert sorted(RateBucket.objects.values_list('count', flat=True)) == [1, 2]


@pytest.mark.django_db(transaction=True)
def test_database_counter_is_atomic_across_connections(settings):
    if connection.vendor != 'postgresql': pytest.skip('PostgreSQL concurrency check')
    settings.RATE_LIMIT_BACKEND = 'database'
    def attempt(_):
        close_old_connections()
        try:
            limit('concurrent', 'same-customer', 7)
            return 'allowed'
        except Failure as error:
            return error.code
        finally:
            close_old_connections()
    with ThreadPoolExecutor(max_workers=4) as workers:
        results = list(workers.map(attempt, range(24)))
    assert results.count('allowed') == 7
    assert results.count('rate_limited') == 17
    assert RateBucket.objects.get().count == 24
