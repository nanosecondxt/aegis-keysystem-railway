"""Public ingress settings for managed Render and Railway deployments."""
import os
from urllib.parse import urlsplit


def deployment_environment(environ=None):
    env = os.environ if environ is None else environ
    hosted = env.get('RAILWAY_SERVICE_ID') or env.get('RENDER_SERVICE_ID')
    return env.get('APP_ENV', 'production' if hosted else 'development')


def public_settings(production, environ=None):
    env = os.environ if environ is None else environ
    platform_host = env.get('RAILWAY_PUBLIC_DOMAIN') or env.get('RENDER_EXTERNAL_HOSTNAME', '')
    origin = env.get('PUBLIC_ORIGIN', 'https://' + platform_host if platform_host else 'http://localhost:8000')
    if env.get('ALLOWED_HOSTS'):
        hosts = [host.strip() for host in env['ALLOWED_HOSTS'].split(',') if host.strip()]
    else:
        hosts = list(dict.fromkeys(filter(None, [platform_host, urlsplit(origin).hostname,
            *([] if production else ['localhost', '127.0.0.1', 'testserver'])])))
    if env.get('RAILWAY_SERVICE_ID') or env.get('RAILWAY_PUBLIC_DOMAIN'):
        if 'healthcheck.railway.app' not in hosts:
            hosts.append('healthcheck.railway.app')
    return origin, hosts
