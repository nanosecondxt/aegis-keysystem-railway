from datetime import timedelta
import uuid
import jwt
import pytest
from django.conf import settings
from django.utils import timezone
from licensing.models import Challenge, ClientSession, RefreshCredential, Device, AuditEvent
from licensing.security import Failure, signing_key
from licensing.services import access_claims
from .conftest import proof, op
pytestmark=pytest.mark.django_db


def test_key_string_digest_and_uniqueness(license_pair,monkeypatch):
    from licensing.security import new_license
    from licensing.models import License
    from django.db import transaction,IntegrityError
    monkeypatch.setattr('secrets.randbelow',lambda n:7)
    value,_,_,_=new_license();assert value=='0'*31+'7'
    key,lic=license_pair
    assert lic.digest!=key and len(lic.digest)==64
    with pytest.raises(IntegrityError),transaction.atomic():
        License.objects.create(digest=lic.digest,digest_kid=lic.digest_kid,masked='0000',product=lic.product)


def test_lifecycle_and_scope(client,active,device_key,license_pair):
    key,lic=license_pair;private,_=device_key
    lic.refresh_from_db();assert lic.first_activated_at and lic.expires_at
    payload={'session_id':active['session_id'],'product':'loader','scope':'resource:read'}
    result=op(client,private,'authorize',payload,active['access_token'])
    assert result.json()['authorized'] is True
    payload['scope']='admin:write'
    denied=client.post('/api/v1/challenges',{'action':'authorize','payload':payload},content_type='application/json',HTTP_AUTHORIZATION='Bearer '+active['access_token'])
    assert denied.status_code==403 and denied.json()['error']['code']=='scope_denied'
    for status,expected in [('suspended','license_suspended'),('revoked','license_revoked')]:
        lic.status=status;lic.save()
        denied=client.post('/api/v1/challenges',{'action':'renew','payload':{'refresh_token':active['refresh_token']}},content_type='application/json')
        assert denied.json()['error']['code']==expected


def test_expiration(client,active,device_key,license_pair):
    _,lic=license_pair
    lic.expires_at=timezone.now()-timedelta(seconds=1);lic.save()
    response=client.post('/api/v1/challenges',{'action':'renew','payload':{'refresh_token':active['refresh_token']}},content_type='application/json')
    assert response.json()['error']['code']=='license_expired'


def test_refresh_rotation_and_reuse(client,active,device_key):
    private,_=device_key
    renewed=op(client,private,'renew',{'refresh_token':active['refresh_token']})
    assert renewed.status_code==200
    assert renewed.json()['refresh_token']!=active['refresh_token']
    reused=op(client,private,'renew',{'refresh_token':active['refresh_token']})
    assert reused.status_code==401 and reused.json()['error']['code']=='refresh_reused'
    assert ClientSession.objects.get(pk=active['session_id']).revoked_at
    assert AuditEvent.objects.filter(event='session.refresh_reuse').exists()


def test_atomic_replay_and_payload_binding(client,active,device_key):
    private,_=device_key;payload={'refresh_token':active['refresh_token']}
    body=proof(client,private,'renew',payload)
    response=client.post('/api/v1/sessions/renew',body,content_type='application/json');assert response.status_code==200
    replay=client.post('/api/v1/sessions/renew',body,content_type='application/json')
    assert replay.json()['error']['code']=='challenge_replayed'
    assert not ClientSession.objects.get(pk=active['session_id']).revoked_at
    fresh=proof(client,private,'renew',{'refresh_token':response.json()['refresh_token']})
    fresh['payload']['refresh_token']='a'*43
    mismatch=client.post('/api/v1/sessions/renew',fresh,content_type='application/json')
    assert mismatch.status_code==401


def test_expired_challenge_and_invalid_proof(client,active,device_key):
    private,_=device_key;body=proof(client,private,'renew',{'refresh_token':active['refresh_token']})
    Challenge.objects.filter(pk=body['challenge_id']).update(expires_at=timezone.now()-timedelta(seconds=1))
    assert client.post('/api/v1/sessions/renew',body,content_type='application/json').json()['error']['code']=='challenge_expired'
    body=proof(client,private,'renew',{'refresh_token':active['refresh_token']});body['signature']='a'*86
    assert client.post('/api/v1/sessions/renew',body,content_type='application/json').json()['error']['code']=='invalid_proof'


def test_logout_and_device_binding(client,active,device_key):
    private,_=device_key
    denied=client.post('/api/v1/challenges',{'action':'logout','payload':{'session_id':str(uuid.uuid4())}},content_type='application/json',HTTP_AUTHORIZATION='Bearer '+active['access_token'])
    assert denied.status_code==403
    response=op(client,private,'logout',{'session_id':active['session_id']},active['access_token'])
    assert response.json()['revoked']
    assert ClientSession.objects.get(pk=active['session_id']).revoked_at


def test_token_expiry_and_strict_claims(active):
    claims=access_claims(active['access_token'])
    claims['exp']=timezone.now()-timedelta(seconds=1)
    token=jwt.encode(claims,signing_key(settings.JWT_PRIVATE_KEY),algorithm='EdDSA',headers={'kid':settings.JWT_KID})
    with pytest.raises(Failure,match='invalid_access_token'): access_claims(token)
    claims['exp']=timezone.now()+timedelta(seconds=60);claims['sid']="' OR 1=1"
    token=jwt.encode(claims,signing_key(settings.JWT_PRIVATE_KEY),algorithm='EdDSA',headers={'kid':settings.JWT_KID})
    with pytest.raises(Failure,match='invalid_access_token'): access_claims(token)


def test_same_device_relogin_recovers_lost_response(client,active,license_pair,device_key):
    key,_=license_pair;private,_=device_key
    result=op(client,private,'session',{'license_key':key,'product':'loader','device_id':active['device_id']})
    assert result.status_code==200
    assert ClientSession.objects.get(pk=active['session_id']).revoked_at


@pytest.mark.parametrize('value',['1'*31,'1'*33,1,'１'*32,'0'*31+'\n'])
def test_input_validation(client,value,device_key):
    _,public=device_key
    response=client.post('/api/v1/challenges',{'action':'activate','payload':{'license_key':value,'product':'loader','public_key':public}},content_type='application/json')
    assert response.status_code==400


def test_redaction(client,license_pair,device_key,caplog):
    key,lic=license_pair;_,public=device_key
    client.post('/api/v1/challenges',{'action':'activate','payload':{'license_key':key,'product':'wrong','public_key':public}},content_type='application/json')
    assert key not in caplog.text
    assert key not in str(list(AuditEvent.objects.values()))
    assert key not in str(list(Challenge.objects.values()))


def test_digest_rotation_preserves_uniqueness(license_pair,settings):
    from licensing.services import find_license
    from licensing.security import mac
    from licensing.models import License
    from django.db import IntegrityError,transaction
    key,lic=license_pair;old_unique=lic.uniqueness_digest
    settings.LICENSE_DIGEST_KEYS={**settings.LICENSE_DIGEST_KEYS,'v2':'second-lookup-secret-value-for-unit-test'}
    settings.LICENSE_ACTIVE_KID='v2'
    found=find_license(key)
    assert found.digest_kid=='v2' and found.uniqueness_digest==old_unique
    with pytest.raises(IntegrityError),transaction.atomic():
        License.objects.create(digest='different',digest_kid='v2',uniqueness_digest=old_unique,masked='0000',product=lic.product)
