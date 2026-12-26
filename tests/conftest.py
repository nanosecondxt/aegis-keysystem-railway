import pytest
from datetime import timedelta
from django.utils import timezone
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
from licensing.models import Product, License, Policy, SetupGate, AdminUser
from licensing.rate import clear_local
from licensing.security import new_license, b64


@pytest.fixture(autouse=True)
def clean_limits(settings):
    clear_local()
    settings.NETWORK_MODE='off'
    yield
    clear_local()


@pytest.fixture
def product(db): return Product.objects.create(slug='loader',name='Loader',scopes=['resource:read'])


@pytest.fixture
def license_pair(product):
    key,kid,digest,unique=new_license()
    Policy.objects.get_or_create(pk=1)
    SetupGate.objects.get_or_create(pk=1)
    lic=License.objects.create(digest=digest,uniqueness_digest=unique,digest_kid=kid,masked='•••• '+key[-4:],product=product,
        duration_days=30,max_devices=2,max_sessions=2)
    lic.projects.add(product)
    return key,lic


@pytest.fixture
def device_key():
    key=ec.generate_private_key(ec.SECP256R1());n=key.public_key().public_numbers()
    return key,{'kty':'EC','crv':'P-256','x':b64(n.x.to_bytes(32,'big')),'y':b64(n.y.to_bytes(32,'big'))}


def sign(key,message):
    r,s=utils.decode_dss_signature(key.sign(message.encode(),ec.ECDSA(hashes.SHA256())))
    return b64(r.to_bytes(32,'big')+s.to_bytes(32,'big'))


def proof(client,key,action,payload,bearer=''):
    headers={'HTTP_AUTHORIZATION':'Bearer '+bearer} if bearer else {}
    response=client.post('/api/v1/challenges',{'action':action,'payload':payload},content_type='application/json',**headers)
    assert response.status_code==200,response.content
    challenge=response.json()
    return {'payload':payload,'challenge_id':challenge['challenge_id'],'signature':sign(key,challenge['message'])}


def op(client,key,action,payload,bearer=''):
    body=proof(client,key,action,payload,bearer)
    path={'activate':'activate','session':'sessions','renew':'sessions/renew','authorize':'authorize','logout':'logout'}[action]
    headers={'HTTP_AUTHORIZATION':'Bearer '+bearer} if bearer else {}
    return client.post('/api/v1/'+path,body,content_type='application/json',**headers)


@pytest.fixture
def active(client,license_pair,device_key):
    key,lic=license_pair;private,public=device_key
    response=op(client,private,'activate',{'license_key':key,'product':'loader','public_key':public})
    assert response.status_code==200,response.content
    return response.json()


def admin_session(client,user,recent=True,recovered=False):
    import time
    from licensing.admin_keys import issue
    from licensing.models import SetupGate
    SetupGate.objects.get_or_create(pk=1)
    _,credential=issue(user)
    client.force_login(user)
    session=client.session
    now=time.time()
    session.update({'epoch':user.auth_epoch,'admin_authenticated':True,'credential_id':str(credential.pk),
        'signed_in':now,'last_seen':now,'reauth':now if recent else 0})
    session.save()


@pytest.fixture
def owner(db): return AdminUser.objects.create_user(username='owner',email='owner@example.test',password='a-long-test-password-123',role='owner')
