import json
import secrets
import time
from pathlib import Path
from django.conf import settings
from django.contrib.auth import login
from django.contrib.auth.hashers import check_password,make_password
from django.db import transaction
from django.utils import timezone
from .models import AdminAccessKey,AdminUser,SetupGate
from .security import mac,audit,Failure

def digest(value):return mac(value,settings.ADMIN_KEY_PEPPER)

def issue(user):
    key=f'{secrets.randbelow(10**32):032d}'
    credential=AdminAccessKey.objects.create(user=user,digest=digest(key),encoded_hash=make_password(key),masked='admin •••• '+key[-4:])
    return key,credential

def seed():
    """Provision this delivery's pre-issued owner key without including its plaintext in source."""
    path=Path(settings.BASE_DIR)/'config'/'bootstrap_admin.json'
    if not path.exists():raise Failure('bootstrap_configuration_missing',503)
    data=json.loads(path.read_text())
    with transaction.atomic():
        gate,_=SetupGate.objects.get_or_create(pk=1)
        gate=SetupGate.objects.select_for_update().get(pk=1)
        if gate.admin_seeded:return
        user=AdminUser.objects.filter(role='owner').order_by('id').first()
        if user is None:
            user=AdminUser(username='owner',email='owner@local.invalid',role='owner',is_active=True)
            user.set_unusable_password();user.save()
        AdminAccessKey.objects.create(user=user,digest=None,encoded_hash=data['hash'],masked=data['masked'])
        gate.admin_seeded=True;gate.save(update_fields=['admin_seeded'])
        audit('admin.initial_key_provisioned',actor='deployment',target=user.pk)

def authenticate_key(value,user_id=None):
    if len(value)!=32 or not value.isascii() or not value.isdecimal():return None
    with transaction.atomic():
        credential=AdminAccessKey.objects.select_for_update(of=('self',)).select_related('user').filter(digest=digest(value),revoked_at=None,user__is_active=True).first()
        if credential is None:
            # Exactly one pre-issued key can lack its HMAC until its first successful login.
            credential=AdminAccessKey.objects.select_for_update(of=('self',)).select_related('user').filter(digest=None,revoked_at=None,user__is_active=True).first()
        if credential is None or (user_id is not None and credential.user_id!=user_id):return None
        if not check_password(value,credential.encoded_hash):return None
        if credential.digest is None:
            credential.digest=digest(value);credential.save(update_fields=['digest'])
        return credential

def begin_session(request,credential):
    request.session.flush()
    login(request,credential.user,backend='django.contrib.auth.backends.ModelBackend')
    now=time.time()
    request.session.update({'epoch':credential.user.auth_epoch,'admin_authenticated':True,
        'credential_id':str(credential.pk),'signed_in':now,'last_seen':now,'reauth':now})

def revoke(user):
    AdminAccessKey.objects.filter(user=user,revoked_at=None).update(revoked_at=timezone.now())
    user.auth_epoch+=1;user.save(update_fields=['auth_epoch'])
