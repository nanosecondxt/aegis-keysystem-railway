import base64
import hashlib
import hmac
import json
import secrets
from functools import lru_cache
from cryptography.fernet import Fernet, MultiFernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils
from django.conf import settings


class Failure(Exception):
    def __init__(self, code, status=400):
        self.code, self.status = code, status
        super().__init__(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def sha(value): return hashlib.sha256(value).hexdigest()
def mac(value, secret): return hmac.new(secret.encode(), value.encode(), hashlib.sha256).hexdigest()
def b64(value): return base64.urlsafe_b64encode(value).decode().rstrip('=')
def unb64(value): return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
def refresh_digest(value): return mac(value, settings.REFRESH_PEPPER)
def encrypt(value): return MultiFernet([Fernet(k) for k in settings.FERNET_KEYS]).encrypt(value.encode()).decode()
def decrypt(value): return MultiFernet([Fernet(k) for k in settings.FERNET_KEYS]).decrypt(value.encode()).decode()


def new_license():
    # Rejection sampling in secrets.randbelow avoids modulo bias and keeps leading zeros.
    key = f'{secrets.randbelow(10**32):032d}'
    kid = settings.LICENSE_ACTIVE_KID
    return key, kid, mac(key, settings.LICENSE_DIGEST_KEYS[kid]), mac(key, settings.LICENSE_UNIQUENESS_KEY)


def validate_public_key(jwk):
    try:
        if set(jwk) != {'kty', 'crv', 'x', 'y'} or jwk['kty'] != 'EC' or jwk['crv'] != 'P-256': raise ValueError()
        x, y = unb64(jwk['x']), unb64(jwk['y'])
        if len(x) != 32 or len(y) != 32 or b64(x) != jwk['x'] or b64(y) != jwk['y']: raise ValueError()
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, 'big'), int.from_bytes(y, 'big'), ec.SECP256R1()).public_key()
    except (KeyError, TypeError, ValueError): raise Failure('invalid_public_key') from None


def verify_signature(jwk, message, signature):
    try:
        raw = unb64(signature)
        if len(raw) != 64: raise ValueError()
        der = utils.encode_dss_signature(int.from_bytes(raw[:32], 'big'), int.from_bytes(raw[32:], 'big'))
        validate_public_key(jwk).verify(der, message.encode(), ec.ECDSA(hashes.SHA256()))
    except Exception: raise Failure('invalid_proof', 401) from None


@lru_cache(maxsize=4)
def signing_key(pem):
    if pem:
        key = serialization.load_pem_private_key(pem.encode(), password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey): raise ValueError('JWT key must be Ed25519')
        return key
    if settings.PRODUCTION: raise ValueError('Missing signing key')
    return ed25519.Ed25519PrivateKey.generate()


def audit(event, actor='', target='', ip='', **data):
    from .models import AuditEvent
    # Callers may only supply a small allowlist of non-secret metadata.
    safe = {k: v for k, v in data.items() if k in {'action', 'count', 'role', 'status', 'reason', 'flags', 'mode'}}
    AuditEvent.objects.create(event=event, actor=str(actor), target=str(target),
                              ip_tag=mac(ip, settings.AUDIT_PEPPER) if ip else '', data=safe)
