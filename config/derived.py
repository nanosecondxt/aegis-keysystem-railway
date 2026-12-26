"""Purpose-separated runtime keys from Render's generated root secret (standard HKDF)."""
import base64
import json
import os
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def defaults():
    root=os.getenv('ROOT_SECRET','')
    if not root:return {}
    if len(root)<32:raise ValueError('ROOT_SECRET must have at least 32 random characters')
    def raw(label,length=32):return HKDF(algorithm=hashes.SHA256(),length=length,salt=None,info=('licensing/v2/'+label).encode()).derive(root.encode())
    def value(label):return base64.urlsafe_b64encode(raw(label)).decode()
    return {'DJANGO_SECRET_KEY':base64.urlsafe_b64encode(raw('django',64)).decode(),'LICENSE_DIGEST_KEYS':json.dumps({'v1':value('license-lookup')}),
        'LICENSE_ACTIVE_KID':'v1','LICENSE_UNIQUENESS_KEY':value('license-uniqueness'),
        'REFRESH_PEPPER':value('refresh'),'AUDIT_PEPPER':value('audit'),'ADMIN_KEY_PEPPER':value('admin-lookup'),
        'FERNET_KEYS':value('mfa-legacy'),
        'JWT_PRIVATE_KEY':Ed25519PrivateKey.from_private_bytes(raw('jwt')).private_bytes(
            serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()).decode(),
        'RUNTIME_DB_PASSWORD':value('runtime-db')}
