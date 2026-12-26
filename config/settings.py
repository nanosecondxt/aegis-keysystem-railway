import json
import os
from urllib.parse import urlsplit
from pathlib import Path
import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from .derived import defaults
from .hosting import deployment_environment, public_settings

for _key,_value in defaults().items():
    os.environ.setdefault(_key,_value)

BASE_DIR = Path(__file__).resolve().parent.parent
ENVIRONMENT = deployment_environment()
PRODUCTION = ENVIRONMENT != 'development'
DEBUG = False
SECRET_KEY = os.getenv('DJANGO_SECRET_KEY', 'local-development-only-do-not-deploy')
PUBLIC_ORIGIN, ALLOWED_HOSTS = public_settings(PRODUCTION)
CSRF_TRUSTED_ORIGINS = [PUBLIC_ORIGIN]
ROOT_URLCONF = 'config.urls'
WSGI_APPLICATION = 'config.wsgi.application'
INSTALLED_APPS = ['django.contrib.auth', 'django.contrib.contenttypes', 'django.contrib.sessions',
                  'django.contrib.messages', 'django.contrib.staticfiles', 'django_otp', 'licensing']
MIDDLEWARE = ['licensing.middleware.EdgeMiddleware', 'django.middleware.security.SecurityMiddleware',
              'whitenoise.middleware.WhiteNoiseMiddleware', 'django.contrib.sessions.middleware.SessionMiddleware',
              'django.middleware.common.CommonMiddleware', 'django.middleware.csrf.CsrfViewMiddleware',
              'django.contrib.auth.middleware.AuthenticationMiddleware',
              'django.contrib.messages.middleware.MessageMiddleware',
              'django.middleware.clickjacking.XFrameOptionsMiddleware', 'licensing.middleware.BrowserSecurityMiddleware']
TEMPLATES = [{'BACKEND': 'django.template.backends.django.DjangoTemplates', 'DIRS': [BASE_DIR / 'templates'],
              'APP_DIRS': True, 'OPTIONS': {'context_processors': [
                  'django.template.context_processors.request', 'django.contrib.auth.context_processors.auth',
                  'django.contrib.messages.context_processors.messages']}}]
DATABASES = {'default': dj_database_url.parse(os.getenv('DATABASE_URL', 'sqlite:///local.sqlite3'), conn_max_age=0)}
if DATABASES['default']['ENGINE'].endswith('postgresql'):
    DATABASES['default']['OPTIONS'] = {'pool': {'min_size': 0, 'max_size': int(os.getenv('DB_POOL_MAX', '3' if os.getenv('RAILWAY_SERVICE_ID') else '5')), 'timeout': 5},
        'connect_timeout':5, 'options':'-c statement_timeout=5000 -c lock_timeout=3000'}
    DATABASES['default']['DISABLE_SERVER_SIDE_CURSORS'] = True
REDIS_URL = os.getenv('REDIS_URL', '')
RATE_LIMIT_BACKEND = os.getenv('RATE_LIMIT_BACKEND', 'auto')
if RATE_LIMIT_BACKEND not in ('auto', 'database', 'redis', 'local'):
    raise ImproperlyConfigured('Invalid rate limit backend')
if RATE_LIMIT_BACKEND == 'redis' and not REDIS_URL:
    raise ImproperlyConfigured('Redis rate limits require REDIS_URL')
if PRODUCTION and RATE_LIMIT_BACKEND == 'local':
    raise ImproperlyConfigured('Production requires shared rate limits')
AUTH_USER_MODEL = 'licensing.AdminUser'
PASSWORD_HASHERS = ['django.contrib.auth.hashers.Argon2PasswordHasher']
AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator', 'OPTIONS': {'min_length': 14}},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'}]
SESSION_ENGINE = 'django.contrib.sessions.backends.db'
SESSION_COOKIE_NAME = '__Host-admin' if PRODUCTION else 'admin'
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SECURE = PRODUCTION
SESSION_COOKIE_SAMESITE = 'Strict'
SESSION_COOKIE_AGE = 8 * 3600
SESSION_SAVE_EVERY_REQUEST = True
CSRF_COOKIE_SECURE = PRODUCTION
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = 'Strict'
SECURE_SSL_REDIRECT = PRODUCTION
SECURE_REDIRECT_EXEMPT = ['^healthz$']
SECURE_HSTS_SECONDS = 31536000 if PRODUCTION else 0
SECURE_HSTS_INCLUDE_SUBDOMAINS = False
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'no-referrer'
X_FRAME_OPTIONS = 'DENY'
USE_TZ = True
TIME_ZONE = 'UTC'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
STATIC_URL = '/static/'
STATIC_ROOT = BASE_DIR / 'staticfiles'
STATICFILES_DIRS = [BASE_DIR / 'static']
STORAGES = {'default': {'BACKEND': 'django.core.files.storage.FileSystemStorage'},
            'staticfiles': {'BACKEND': 'whitenoise.storage.CompressedManifestStaticFilesStorage'}}
DATA_UPLOAD_MAX_MEMORY_SIZE = 32768
DATA_UPLOAD_MAX_NUMBER_FIELDS = 50
LICENSE_DIGEST_KEYS = json.loads(os.getenv('LICENSE_DIGEST_KEYS', '{"local":"development-lookup-secret-change-me-000"}'))
LICENSE_ACTIVE_KID = os.getenv('LICENSE_ACTIVE_KID', 'local')
LICENSE_UNIQUENESS_KEY = os.getenv('LICENSE_UNIQUENESS_KEY', 'development-uniqueness-secret-change-me-000')
REFRESH_PEPPER = os.getenv('REFRESH_PEPPER', 'development-refresh-secret-change-me-000')
AUDIT_PEPPER = os.getenv('AUDIT_PEPPER', 'development-audit-secret-change-me-00000')
FERNET_KEYS = os.getenv('FERNET_KEYS', 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=').split(',')
JWT_PRIVATE_KEY = os.getenv('JWT_PRIVATE_KEY', '').replace('\\n', '\n')
JWT_KID = os.getenv('JWT_KID', 'v1')
JWT_ISSUER = PUBLIC_ORIGIN
JWT_AUDIENCE = 'licensing-api'
ACCESS_SECONDS = 120
REFRESH_SECONDS = 86400
SESSION_ABSOLUTE_SECONDS = 7 * 86400
CHALLENGE_SECONDS = 60
ADMIN_IDLE_SECONDS = 1800
REAUTH_SECONDS = 300
AUDIT_RETENTION_DAYS = int(os.getenv('AUDIT_RETENTION_DAYS', '365'))
ADMIN_KEY_PEPPER=os.getenv('ADMIN_KEY_PEPPER','development-admin-key-secret-change-me-000')
TRUSTED_PROXY_CIDRS=[v.strip() for v in os.getenv('TRUSTED_PROXY_CIDRS','').split(',') if v.strip()]
API_IP_RATE=int(os.getenv('API_IP_RATE','6000'))
IPINFO_TOKEN = os.getenv('IPINFO_TOKEN', '')
NETWORK_MODE = os.getenv('NETWORK_MODE', 'off') # off / observe / enforce
NETWORK_OUTAGE = os.getenv('NETWORK_OUTAGE', 'allow') # allow / deny
NETWORK_DENY_FLAGS = os.getenv('NETWORK_DENY_FLAGS', 'tor,proxy').split(',')
WARP_PROVIDER_NAMES = ['cloudflare warp', 'warp']
LOGGING = {'version': 1, 'disable_existing_loggers': False,
           'handlers': {'console': {'class': 'logging.StreamHandler'}},
           'root': {'handlers': ['console'], 'level': 'WARNING'},
           'loggers': {'django.request': {'handlers': ['console'], 'level': 'CRITICAL', 'propagate': False}}}
if PRODUCTION:
    origin=urlsplit(PUBLIC_ORIGIN)
    checks = [SECRET_KEY != 'local-development-only-do-not-deploy', len(SECRET_KEY)>=32, '*' not in ALLOWED_HOSTS,
              len(ADMIN_KEY_PEPPER)>=32 and 'development' not in ADMIN_KEY_PEPPER,
              bool(JWT_PRIVATE_KEY), PUBLIC_ORIGIN.startswith('https://'),
              origin.scheme=='https', bool(origin.hostname), not origin.username, not origin.password,
              not origin.path, not origin.query, not origin.fragment, origin.hostname in ALLOWED_HOSTS,
              DATABASES['default']['ENGINE'].endswith('postgresql'),
              LICENSE_ACTIVE_KID in LICENSE_DIGEST_KEYS,
              len(LICENSE_UNIQUENESS_KEY) >= 32 and 'development' not in LICENSE_UNIQUENESS_KEY,
              all(len(k) >= 32 and 'development' not in k for k in LICENSE_DIGEST_KEYS.values()),
              len(REFRESH_PEPPER) >= 32 and 'development' not in REFRESH_PEPPER,
              len(AUDIT_PEPPER) >= 32 and 'development' not in AUDIT_PEPPER,
              FERNET_KEYS[0] != 'MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=']
    if not all(checks):
        raise ImproperlyConfigured('Production requires PostgreSQL, shared rate limits, HTTPS origin and strong runtime secrets')
    from cryptography.fernet import Fernet
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try:
        for value in FERNET_KEYS: Fernet(value)
        if not isinstance(serialization.load_pem_private_key(JWT_PRIVATE_KEY.encode(),password=None),Ed25519PrivateKey):
            raise ValueError()
    except (ValueError,TypeError): raise ImproperlyConfigured('Invalid cryptographic key configuration') from None
if NETWORK_MODE not in ('off', 'observe', 'enforce') or NETWORK_OUTAGE not in ('allow', 'deny'):
    raise ImproperlyConfigured('Invalid network policy')
