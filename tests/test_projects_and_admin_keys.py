from io import StringIO
import time,uuid
import pytest
from django.core.management import call_command
from django.contrib.auth.hashers import check_password
from licensing.admin_keys import seed,issue,authenticate_key
from licensing.models import AdminAccessKey,SetupGate,AdminUser,Product,ClientSession
from .conftest import admin_session,op
pytestmark=pytest.mark.django_db

def test_bootstrap_once_and_no_public_registration(client):
    seed()
    assert AdminUser.objects.filter(role='owner').count()==1
    assert AdminAccessKey.objects.count()==1
    seed();assert AdminAccessKey.objects.count()==1
    assert client.get('/register').status_code==404
    assert client.get('/enroll').status_code==404

def test_key_rotation_revokes_old_and_other_sessions(client,owner):
    key,credential=issue(owner)
    assert client.post('/login',{'access_key':key}).status_code==302
    result=client.post('/access-key',{'idempotency_key':str(uuid.uuid4())})
    assert result.status_code==200
    assert authenticate_key(key) is None
    assert client.get('/').status_code==200

def test_reauth_uses_same_admin_only(client,owner):
    key,_=issue(owner)
    client.post('/login',{'access_key':key})
    other=AdminUser.objects.create_user(username='other',email='o@example.test',role='owner')
    other_key,_=issue(other)
    assert client.post('/reauth',{'access_key':other_key}).status_code==200
    assert client.post('/reauth',{'access_key':key}).status_code==302

def test_operator_recovery(owner):
    old,_=issue(owner);SetupGate.objects.get_or_create(pk=1)
    output=StringIO();call_command('issue_admin_key','owner',stdout=output)
    replacement=output.getvalue().strip().splitlines()[-1]
    assert authenticate_key(old) is None
    assert authenticate_key(replacement).user_id==owner.pk

def test_one_customer_key_multiple_projects(client,license_pair,device_key):
    key,lic=license_pair;private,public=device_key
    second=Product.objects.create(slug='second',name='Second app',scopes=['resource:read'])
    lic.projects.add(second);lic.max_sessions=2;lic.save()
    first=op(client,private,'activate',{'license_key':key,'product':'loader','public_key':public}).json()
    second_tokens=op(client,private,'activate',{'license_key':key,'product':'second','public_key':public}).json()
    assert first['device_id']==second_tokens['device_id']
    assert first['product']=='loader' and second_tokens['product']=='second'
    assert not ClientSession.objects.get(pk=first['session_id']).revoked_at
    denied=client.post('/api/v1/challenges',{'action':'authorize','payload':{
        'session_id':first['session_id'],'product':'second','scope':'resource:read'}},content_type='application/json',HTTP_AUTHORIZATION='Bearer '+first['access_token'])
    assert denied.status_code==403
    lic.projects.remove(second)
    denied=client.post('/api/v1/challenges',{'action':'renew','payload':{'refresh_token':second_tokens['refresh_token']}},content_type='application/json')
    assert denied.status_code==403

def test_project_management_and_shared_key_scope(client,owner,license_pair):
    admin_session(client,owner)
    result=client.post('/projects/new',{'slug':'game','name':'Game','description':'Example','scope_list':'resource:read',
        'idempotency_key':str(uuid.uuid4())})
    assert result.status_code==302
    for path in ('/','/projects','/projects/game','/customers','/integration','/licenses'):
        assert client.get(path).status_code==200,path
    _,lic=license_pair;second=Product.objects.get(pk='game');lic.projects.add(second)
    scoped=AdminUser.objects.create_user(username='support2',email='s2@example.test',role='support');scoped.products.add(lic.product)
    admin_session(client,scoped)
    assert client.get('/api/v1/admin/licenses/'+str(lic.pk)).status_code==404

def test_add_purchase_to_existing_key_and_revoke_project(client,owner,product,device_key):
    from .test_admin import mutation
    admin_session(client,owner)
    second=Product.objects.create(slug='tool',name='Tool',scopes=['resource:read'])
    body={'projects':['loader'],'customer_ref':'customer-42','duration_days':30,'max_devices':1,'max_sessions':2,'count':1}
    response=client.post('/api/v1/admin/licenses',body,content_type='application/json',HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4()))
    assert response.status_code==201,response.content
    value=response.json();key=value['keys'][0]
    assert client.post('/api/v1/admin/licenses',body,content_type='application/json',HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4())).json()['error']['code']=='customer_has_license'
    from licensing.models import License
    lic=License.objects.get(pk=value['licenses'][0]['id'])
    assert mutation(client,lic,'projects',projects=['loader','tool']).status_code==200
    private,public=device_key
    tokens=op(client,private,'activate',{'license_key':key,'product':'tool','public_key':public}).json()
    assert tokens['product']=='tool'
    assert mutation(client,lic,'projects',projects=['loader']).status_code==200
    assert ClientSession.objects.get(pk=tokens['session_id']).revoked_at

def test_sdk_requires_admin_session(client,owner):
    assert client.get('/integration/sdk.zip').status_code==302
    admin_session(client,owner)
    response=client.get('/integration/sdk.zip')
    import io,zipfile
    with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
        assert 'aegis-cpp-sdk/include/licensing.hpp' in archive.namelist()
