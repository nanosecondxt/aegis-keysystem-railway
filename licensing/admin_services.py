import json
import uuid
from datetime import timedelta
from django.db import transaction
from django.db.models import Exists,OuterRef
from django.utils import timezone
from .models import AdminUser, License, ClientSession, Idempotency, Policy, SetupGate, Product
from .security import Failure, audit, canonical, new_license, sha


def visible(user):
    if user.role=='owner':return License.objects.all()
    unauthorized=License.projects.through.objects.filter(license_id=OuterRef('pk')).exclude(product_id__in=user.products.values('pk'))
    return License.objects.filter(product__in=user.products.all()).annotate(_outside_scope=Exists(unauthorized)).filter(_outside_scope=False)


def serialized(lic):
    return {'id': str(lic.pk), 'masked': lic.masked, 'product': lic.product_id, 'projects':list(lic.projects.values_list('pk',flat=True)) or [lic.product_id], 'status': lic.status,
            'expires_at': lic.expires_at.isoformat() if lic.expires_at else None,
            'first_activated_at': lic.first_activated_at.isoformat() if lic.first_activated_at else None,
            'duration_days': lic.duration_days, 'max_devices': lic.max_devices, 'max_sessions': lic.max_sessions,
            'customer_ref': lic.customer_ref, 'notes': lic.notes, 'reset_count': lic.reset_count}


def idempotent(user, key, fingerprint_data, operation):
    try: key = uuid.UUID(str(key))
    except ValueError: raise Failure('idempotency_key_required') from None
    fingerprint = sha(canonical(fingerprint_data))
    with transaction.atomic():
        # Consistent lock order also makes last-owner changes safe between different owners.
        SetupGate.objects.select_for_update().get(pk=1)
        # All mutations from one administrator serialize, including different workers.
        AdminUser.objects.select_for_update().get(pk=user.pk)
        previous = Idempotency.objects.filter(actor=user, key=key).first()
        if previous:
            if previous.fingerprint != fingerprint: raise Failure('idempotency_conflict', 409)
            return dict(previous.result, replayed=True)
        result = operation()
        stored = {k:v for k,v in result.items() if k not in ('keys', 'invitation','admin_key')}
        Idempotency.objects.create(actor=user, key=key, fingerprint=fingerprint, result=stored)
        return dict(result, replayed=False)


def create_licenses(user, data, ip):
    if user.role not in ('owner','administrator'): raise Failure('permission_denied', 403)
    if user.role!='owner' and any(not user.products.filter(pk=p.pk).exists() for p in data['projects']):raise Failure('permission_denied',403)
    if data['customer_ref']:
        if data['count']!=1:raise Failure('one_key_per_customer',409)
        if License.objects.filter(customer_ref=data['customer_ref']).exclude(status='revoked').exists():raise Failure('customer_has_license',409)
    keys, rows = [], []
    for _ in range(data['count']):
        key, kid, digest, unique = new_license()
        # A uniqueness violation rolls back the whole batch; callers can safely retry with a new request.
        lic = License.objects.create(digest=digest, uniqueness_digest=unique, digest_kid=kid, masked='•••• '+key[-4:],
            **{k:data[k] for k in ('product','customer_ref','notes','duration_days','expires_at','max_devices','max_sessions')})
        lic.projects.set(data['projects'])
        keys.append(key)
        rows.append(serialized(lic))
        audit('license.created', actor=user.pk, target=lic.pk, ip=ip)
    return {'licenses': rows, 'keys': keys}


def mutate(user, license_id, data, ip):
    lic = visible(user).select_for_update().filter(pk=license_id).first()
    if not lic: raise Failure('not_found',404)
    action = data['action']
    if user.role == 'support' and action != 'notes': raise Failure('permission_denied',403)
    policy, _ = Policy.objects.get_or_create(pk=1)
    now = timezone.now()
    if action == 'notes':
        if data['customer_ref'] and lic.status!='revoked' and License.objects.filter(customer_ref=data['customer_ref']).exclude(status='revoked').exclude(pk=lic.pk).exists():raise Failure('customer_has_license',409)
        lic.notes, lic.customer_ref = data['notes'], data['customer_ref']
    elif action in ('suspend','resume','revoke'):
        if lic.status == 'revoked': raise Failure('revocation_permanent',409)
        lic.status = {'suspend':'suspended','resume':'active','revoke':'revoked'}[action]
        ClientSession.objects.filter(license=lic,revoked_at=None).update(revoked_at=now)
    elif action == 'renew':
        if lic.status == 'revoked': raise Failure('revocation_permanent',409)
        if not now < data['expires_at'] <= now+timedelta(days=policy.max_duration_days): raise Failure('duration_limit')
        if lic.expires_at and data['expires_at'] <= lic.expires_at: raise Failure('renewal_must_extend')
        lic.expires_at = data['expires_at']
        lic.duration_days = None
    elif action == 'reset':
        if lic.reset_count >= policy.max_resets: raise Failure('reset_limit',409)
        if lic.last_reset_at and now < lic.last_reset_at+timedelta(hours=policy.reset_cooldown_hours): raise Failure('reset_cooldown',409)
        devices = lic.devices.filter(revoked_at=None)
        if data['device_id']: devices = devices.filter(pk=data['device_id'])
        ids = list(devices.values_list('id',flat=True))
        if not ids: raise Failure('device_not_found',404)
        devices.update(revoked_at=now)
        ClientSession.objects.filter(device_id__in=ids,revoked_at=None).update(revoked_at=now)
        lic.reset_count += 1
        lic.last_reset_at = now
    elif action == 'revoke_sessions':
        sessions=ClientSession.objects.filter(license=lic,revoked_at=None)
        if data.get('session_id'): sessions=sessions.filter(pk=data['session_id'])
        sessions.update(revoked_at=now)
    elif action=='projects':
        if user.role!='owner' and any(not user.products.filter(pk=p.pk).exists() for p in data['projects']):raise Failure('permission_denied',403)
        lic.projects.set(data['projects']);lic.product=list(data['projects'])[0]
        ClientSession.objects.filter(license=lic,revoked_at=None).exclude(project__in=data['projects']).update(revoked_at=now)
    elif action == 'network_override': lic.network_override_until = now+timedelta(hours=data['override_hours'])
    elif action == 'limits':
        if data['max_devices'] > policy.max_devices or data['max_sessions'] > policy.max_sessions: raise Failure('policy_limit')
        if lic.devices.filter(revoked_at=None).count() > data['max_devices']: raise Failure('reset_devices_first',409)
        if ClientSession.objects.filter(license=lic, revoked_at=None, expires_at__gt=now, absolute_expires_at__gt=now).count() > data['max_sessions']:
            raise Failure('revoke_sessions_first',409)
        lic.max_devices, lic.max_sessions = data['max_devices'], data['max_sessions']
    lic.save()
    # Only a constrained reason code enters the security stream; free text stays in license notes.
    audit('license.'+action, actor=user.pk,target=lic.pk,ip=ip,action=action,reason=data['reason'])
    return {'license':serialized(lic)}
