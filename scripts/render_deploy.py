"""Render/Railway pre-deploy: migrations, restricted DB role and initial admin provisioning."""
import os
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
os.environ.setdefault('DJANGO_SETTINGS_MODULE','config.settings')
import django
django.setup()
from django.core.management import call_command
from config.derived import defaults
from licensing.admin_keys import seed
from licensing.models import Product
import psycopg
from psycopg import sql

call_command('migrate',interactive=False)
password=defaults()['RUNTIME_DB_PASSWORD']
with psycopg.connect(os.environ['DATABASE_URL'],connect_timeout=10) as conn:
    with conn.cursor() as cursor:
        exists=cursor.execute('SELECT rolsuper,rolcreatedb,rolcreaterole,rolreplication,rolbypassrls FROM pg_roles WHERE rolname=%s',('licensing_runtime',)).fetchone()
        if exists and any(exists):raise RuntimeError('Runtime database role has unexpected elevated privileges')
        if exists and cursor.execute('SELECT 1 FROM pg_auth_members WHERE member=(SELECT oid FROM pg_roles WHERE rolname=%s)',('licensing_runtime',)).fetchone():
            raise RuntimeError('Runtime database role has unexpected memberships')
        command='ALTER ROLE' if exists else 'CREATE ROLE'
        cursor.execute(sql.SQL(command+' {} LOGIN PASSWORD {}').format(
            sql.Identifier('licensing_runtime'),sql.Literal(password)))
        database=cursor.execute('SELECT current_database()').fetchone()[0]
        cursor.execute(sql.SQL('GRANT CONNECT ON DATABASE {} TO licensing_runtime').format(sql.Identifier(database)))
        cursor.execute('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
        cursor.execute('GRANT USAGE ON SCHEMA public TO licensing_runtime')
        cursor.execute('GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA public TO licensing_runtime')
        cursor.execute('GRANT USAGE,SELECT ON ALL SEQUENCES IN SCHEMA public TO licensing_runtime')
        cursor.execute('REVOKE ALL ON licensing_auditevent FROM licensing_runtime')
        cursor.execute('GRANT SELECT,INSERT ON licensing_auditevent TO licensing_runtime')
        cursor.execute('REVOKE ALL ON django_migrations FROM licensing_runtime')
        cursor.execute('GRANT SELECT ON django_migrations TO licensing_runtime')
seed()
Product.objects.get_or_create(slug='starter',defaults={'name':'My first project','scopes':['resource:read'],
    'description':'Your first application. Rename it or create another project.'})
print('Schema, restricted runtime role and administrator access are ready. No credentials printed.')
