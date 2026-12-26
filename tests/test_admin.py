import time
import uuid
from datetime import timedelta
import pytest
from django.test import Client
from django.utils import timezone
from django_otp.oath import TOTP
from licensing.models import AdminUser, Product, Device, MFADevice, AuditEvent
from licensing.security import encrypt
from licensing.admin_keys import issue
from .conftest import admin_session
pytestmark=pytest.mark.django_db


def mutation(client,lic,action,**extra):
    return client.post('/api/v1/admin/licenses/'+str(lic.pk),{'action':action,'reason':'customer_request',**extra},content_type='application/json',HTTP_IDEMPOTENCY_KEY=str(uuid.uuid4()))


def test_object_and_role_permissions(client,license_pair):
    _,lic=license_pair
    support=AdminUser.objects.create_user(username='support',email='s@example.test',role='support')
    admin_session(client,support)
    assert client.get('/api/v1/admin/licenses/'+str(lic.pk)).status_code==404
    support.products.add(lic.product)
    assert client.get('/api/v1/admin/licenses/'+str(lic.pk)).status_code==200
    assert mutation(client,lic,'revoke').status_code==403
    assert mutation(client,lic,'notes',notes='<script>unsafe</script>').status_code==200
    assert '<script>unsafe</script>' not in client.get('/licenses/'+str(lic.pk)).content.decode()
    assert client.get('/staff').status_code==403


def test_recent_reauth_and_epoch_revocation(client,owner,license_pair):
    _,lic=license_pair;admin_session(client,owner,recent=False)
    assert mutation(client,lic,'revoke').json()['error']['code']=='reauth_required'
    admin_session(client,owner)
    owner.auth_epoch+=1;owner.save()
    assert client.get('/api/v1/admin/licenses').status_code==401


def test_idempotency_once_keys(client,owner,product):
    admin_session(client,owner);key=str(uuid.uuid4())
    body={'product':'loader','duration_days':30,'max_devices':1,'max_sessions':1,'count':2}
    first=client.post('/api/v1/admin/licenses',body,content_type='application/json',HTTP_IDEMPOTENCY_KEY=key)
    assert first.status_code==201,first.content
    assert len(first.json()['keys'])==2
    repeat=client.post('/api/v1/admin/licenses',body,content_type='application/json',HTTP_IDEMPOTENCY_KEY=key)
    assert repeat.json()['replayed'] and 'keys' not in repeat.json()
    body['count']=3
    assert client.post('/api/v1/admin/licenses',body,content_type='application/json',HTTP_IDEMPOTENCY_KEY=key).status_code==409


def test_device_resets_cooldown_and_retirement(client,owner,active,license_pair):
    _,lic=license_pair;admin_session(client,owner)
    assert mutation(client,lic,'reset').status_code==200
    assert Device.objects.get(pk=active['device_id']).revoked_at
    # Cooldown checked even when no live devices remain.
    assert mutation(client,lic,'reset').json()['error']['code']=='reset_cooldown'
    lic.refresh_from_db();assert lic.reset_count==1


def test_permanent_revocation_and_renewal(client,owner,license_pair):
    _,lic=license_pair;admin_session(client,owner)
    assert mutation(client,lic,'renew',expires_at=(timezone.now()+timedelta(days=60)).isoformat()).status_code==200
    assert mutation(client,lic,'revoke').status_code==200
    assert mutation(client,lic,'resume').json()['error']['code']=='revocation_permanent'


def test_csrf_required_and_no_public_registration(owner):
    client=Client(enforce_csrf_checks=True);admin_session(client,owner)
    assert client.post('/api/v1/admin/licenses',{},content_type='application/json').status_code==403
    assert client.get('/register').status_code==404


def test_admin_key_login_is_separate_from_customer_license(client,owner,license_pair):
    key,_=issue(owner)
    customer_key,_=license_pair
    assert client.post('/login',{'access_key':customer_key}).status_code==200
    assert not client.session.get('admin_authenticated')
    assert client.post('/login',{'access_key':key}).status_code==302
    assert client.session['admin_authenticated']
    assert AuditEvent.objects.filter(event='admin.login').exists()


def test_csv_formula_safety():
    from licensing.views import safe_csv
    assert safe_csv('=cmd()').startswith("'")


def test_search_never_places_keys_in_urls(client,owner,license_pair):
    key,_=license_pair;admin_session(client,owner)
    response=client.post('/licenses',{'q':key})
    assert response.status_code==400
    assert key not in str(dict(client.session))
    response=client.post('/licenses',{'q':'customer ref','status':'active'})
    assert response.url=='/licenses' and '?' not in response.url
    page=client.get('/licenses')
    assert page.status_code==200 and b'csrfmiddlewaretoken' in page.content
    assert key.encode() not in page.content


def test_reset_limit_and_admin_product_scope(client,license_pair,active):
    from licensing.models import Policy
    _,lic=license_pair
    user=AdminUser.objects.create_user(username='admin',email='admin@example.test',role='administrator')
    admin_session(client,user)
    assert mutation(client,lic,'revoke').status_code==404
    user.products.add(lic.product)
    Policy.objects.filter(pk=1).update(max_resets=0)
    assert mutation(client,lic,'reset').json()['error']['code']=='reset_limit'
