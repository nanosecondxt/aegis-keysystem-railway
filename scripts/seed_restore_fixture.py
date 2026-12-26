"""Disposable CI restore data. Refuses production mode and non-loopback databases."""
import os
import sys
from pathlib import Path
from urllib.parse import urlsplit
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
if os.getenv('APP_ENV','development')!='development' or urlsplit(os.environ.get('DATABASE_URL','')).hostname not in ('127.0.0.1','localhost'):
    raise SystemExit('Restore fixture only supports local development databases')
os.environ.setdefault('DJANGO_SETTINGS_MODULE','config.settings')
import django
django.setup()
from cryptography.hazmat.primitives.asymmetric import ec,utils
from cryptography.hazmat.primitives import hashes
from licensing.models import Product,License
from licensing.security import new_license,b64,audit
from licensing.services import make_challenge,execute
product,_=Product.objects.get_or_create(slug='restore-fixture',defaults={'name':'Restore Fixture','scopes':['resource:read']})
key,kid,digest,unique=new_license()
license=License.objects.create(product=product,digest=digest,digest_kid=kid,uniqueness_digest=unique,
    masked='•••• '+key[-4:],duration_days=30,customer_ref='restore-rehearsal')
private=ec.generate_private_key(ec.SECP256R1());numbers=private.public_key().public_numbers()
public={'kty':'EC','crv':'P-256','x':b64(numbers.x.to_bytes(32,'big')),'y':b64(numbers.y.to_bytes(32,'big'))}
payload={'license_key':key,'product':product.slug,'public_key':public}
challenge=make_challenge('activate',payload,'','127.0.0.1')
r,s=utils.decode_dss_signature(private.sign(challenge['message'].encode(),ec.ECDSA(hashes.SHA256())))
execute('activate',payload,'',challenge['challenge_id'],b64(r.to_bytes(32,'big')+s.to_bytes(32,'big')),'127.0.0.1')
audit('restore.fixture',target=license.pk)
print('Seeded disposable restore fixture; no credentials emitted')
