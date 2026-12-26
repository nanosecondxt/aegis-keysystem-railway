import os
import runpy
from pathlib import Path
from urllib.parse import urlsplit
from unittest.mock import Mock
import pytest
from config.derived import defaults
from config.deployment import runtime_database_url
from licensing.models import AdminAccessKey,Product

def test_root_derivation_is_stable_and_separated(monkeypatch):
    monkeypatch.setenv('ROOT_SECRET','a'*48)
    first=defaults();second=defaults()
    assert first==second
    purposes=[first[k] for k in ('DJANGO_SECRET_KEY','LICENSE_UNIQUENESS_KEY','REFRESH_PEPPER','AUDIT_PEPPER','ADMIN_KEY_PEPPER')]
    assert len(set(purposes))==len(purposes)
    monkeypatch.setenv('ROOT_SECRET','b'*48)
    assert defaults()['ADMIN_KEY_PEPPER']!=first['ADMIN_KEY_PEPPER']

def test_gunicorn_gets_restricted_url(monkeypatch):
    monkeypatch.setenv('ROOT_SECRET','a'*48)
    monkeypatch.setenv('DATABASE_URL','postgresql://migration_owner:owner-secret@internal-host:5432/licensing?sslmode=require')
    result=runtime_database_url();parsed=urlsplit(result)
    assert parsed.username=='licensing_runtime'
    assert 'owner-secret' not in result
    assert parsed.hostname=='internal-host' and parsed.query=='sslmode=require'

def test_startup_replaces_owner_credentials_before_exec(monkeypatch,settings):
    monkeypatch.setenv('ROOT_SECRET','a'*48)
    monkeypatch.setenv('APP_ENV','production')
    monkeypatch.setenv('DATABASE_URL','postgresql://migration_owner:owner-secret@internal-host/licensing')
    captured={}
    def execute(program,args):
        captured.update(program=program,args=args,url=os.environ['DATABASE_URL'])
    monkeypatch.setattr('os.execvp',execute)
    runpy.run_path(str(Path(settings.BASE_DIR)/'scripts'/'start.py'),run_name='__main__')
    assert captured['program']=='gunicorn'
    assert urlsplit(captured['url']).username=='licensing_runtime'
    assert 'owner-secret' not in captured['url'] and 'migration_owner' not in captured['url']

@pytest.mark.django_db
def test_render_predeploy_initializes_once(monkeypatch,settings):
    monkeypatch.setenv('ROOT_SECRET','a'*48)
    monkeypatch.setenv('DATABASE_URL','postgresql://not-used')
    cursor=Mock()
    cursor.__enter__=Mock(return_value=cursor);cursor.__exit__=Mock(return_value=False)
    # Role does not exist; later current_database query returns its name.
    cursor.execute.return_value=cursor
    cursor.fetchone.side_effect=[None,('licensing',)]
    connection=Mock();connection.__enter__=Mock(return_value=connection);connection.__exit__=Mock(return_value=False)
    connection.cursor.return_value=cursor
    monkeypatch.setattr('psycopg.connect',Mock(return_value=connection))
    migrate=Mock();monkeypatch.setattr('django.core.management.call_command',migrate)
    path=Path(settings.BASE_DIR)/'scripts'/'render_deploy.py'
    runpy.run_path(str(path),run_name='__main__')
    migrate.assert_called_once_with('migrate',interactive=False)
    assert AdminAccessKey.objects.count()==1 and Product.objects.filter(pk='starter').exists()
