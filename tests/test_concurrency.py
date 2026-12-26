from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import pytest
from django.db import connection,close_old_connections
from cryptography.hazmat.primitives.asymmetric import ec
from licensing.models import Device
from licensing.services import make_challenge,execute
from licensing.security import b64,Failure
from .conftest import sign


@pytest.mark.postgres
@pytest.mark.django_db(transaction=True)
def test_concurrent_activation_cannot_exceed_limit(license_pair):
    if connection.vendor!='postgresql':pytest.skip('PostgreSQL row locks are required')
    key,lic=license_pair;lic.max_devices=1;lic.max_sessions=1;lic.save()
    barrier=Barrier(2)
    def enroll(_):
        close_old_connections()
        private=ec.generate_private_key(ec.SECP256R1());n=private.public_key().public_numbers()
        payload={'license_key':key,'product':'loader','public_key':{'kty':'EC','crv':'P-256','x':b64(n.x.to_bytes(32,'big')),'y':b64(n.y.to_bytes(32,'big'))}}
        challenge=make_challenge('activate',payload,'','127.0.0.1')
        barrier.wait(timeout=10)
        try:
            execute('activate',payload,'',challenge['challenge_id'],sign(private,challenge['message']),'127.0.0.1')
            return 'ok'
        except Failure as error:return error.code
        finally:close_old_connections()
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(enroll,range(2)))
    assert sorted(results)==['device_limit','ok']
    assert Device.objects.filter(license=lic,revoked_at=None).count()==1
