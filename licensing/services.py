import secrets
from datetime import timedelta
import jwt
from django.conf import settings
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from .models import License, Device, ClientSession, RefreshCredential, Challenge, Product
from .security import Failure, audit, canonical, mac, new_license, refresh_digest, sha, signing_key, validate_public_key, verify_signature
from .rate import limit
from .schemas import UUID, PRODUCT, validate, obj
from .network import assess


def find_license(key):
    lookup = Q()
    for kid, secret in settings.LICENSE_DIGEST_KEYS.items():
        lookup |= Q(digest_kid=kid, digest=mac(key, secret))
    lic = License.objects.filter(lookup).first()
    if lic is None: raise Failure('invalid_license', 401)
    # Lazy lookup-digest migration requires the plaintext only during successful key authentication.
    active_kid = settings.LICENSE_ACTIVE_KID
    if lic.digest_kid != active_kid:
        License.objects.filter(pk=lic.pk,digest_kid=lic.digest_kid).update(
            digest_kid=active_kid,digest=mac(key,settings.LICENSE_DIGEST_KEYS[active_kid]))
        lic.refresh_from_db()
    return lic


def project_allowed(lic,slug):
    return lic.product_id==slug or lic.projects.filter(pk=slug).exists()


def session_project(session):
    return session.project or session.license.product


def state(lic):
    if lic.status == 'suspended': raise Failure('license_suspended', 403)
    if lic.status == 'revoked': raise Failure('license_revoked', 403)
    if lic.expires_at and lic.expires_at <= timezone.now(): raise Failure('license_expired', 403)


def access_claims(token):
    try:
        claims = jwt.decode(token, signing_key(settings.JWT_PRIVATE_KEY).public_key(), algorithms=['EdDSA'],
                            audience=settings.JWT_AUDIENCE, issuer=settings.JWT_ISSUER,
                            options={'require': ['exp', 'iat', 'nbf', 'iss', 'aud', 'sub', 'sid', 'did', 'product', 'scopes', 'cnf', 'jti']})
        if jwt.get_unverified_header(token).get('kid') != settings.JWT_KID: raise ValueError()
        validate(obj({'sid':UUID,'sub':UUID,'did':UUID,'product':PRODUCT,
                      'scopes':{'type':'array','items':{'type':'string'},'maxItems':100},
                      'cnf':{'type':'string','pattern':'^[0-9a-f]{64}$'}},required=['sid','sub','did','product','scopes','cnf']) | {'additionalProperties':True}, claims)
        return claims
    except (jwt.PyJWTError, ValueError, TypeError, Failure): raise Failure('invalid_access_token', 401) from None


def context(action, payload, bearer):
    """Resolve only from credentials and verify object bindings before any lookup result escapes."""
    if action in ('activate', 'session'):
        lic = find_license(payload['license_key'])
        if not project_allowed(lic,payload['product']): raise Failure('product_denied', 403)
        if action == 'activate':
            validate_public_key(payload['public_key'])
            return lic, payload['public_key'], None
        device = Device.objects.filter(pk=payload['device_id'], license=lic, revoked_at=None).first()
        if not device: raise Failure('device_denied', 403)
        return lic, device.public_key, device
    if action == 'renew':
        credential = RefreshCredential.objects.select_related('session__license', 'session__device').filter(
            digest=refresh_digest(payload['refresh_token'])).first()
        if not credential: raise Failure('invalid_refresh_token', 401)
        return credential.session.license, credential.session.device.public_key, credential.session
    claims = access_claims(bearer)
    session = ClientSession.objects.select_related('license__product', 'device').filter(pk=claims['sid']).first()
    if (session is None or str(session.pk) != payload['session_id'] or str(session.license_id) != claims['sub'] or
        str(session.device_id) != claims['did'] or (session.project_id or session.license.product_id) != claims['product'] or
        sha(canonical(session.device.public_key)) != claims['cnf']): raise Failure('session_denied', 403)
    if action == 'authorize' and (payload['product'] != claims['product'] or payload['scope'] not in claims['scopes']):
        raise Failure('scope_denied', 403)
    return session.license, session.device.public_key, session


def live_session(session):
    if not project_allowed(session.license,session_project(session).pk):raise Failure('product_denied',403)
    now = timezone.now()
    if session.revoked_at: raise Failure('session_revoked', 401)
    if session.expires_at <= now or session.absolute_expires_at <= now: raise Failure('session_expired', 401)
    if session.device.revoked_at: raise Failure('device_denied', 403)


def make_challenge(action, payload, bearer, ip):
    lic, public_key, binding = context(action, payload, bearer)
    state(lic)
    if isinstance(binding, ClientSession): live_session(binding)
    limit('license', lic.pk, 120)
    assess(lic, ip)
    challenge = Challenge(license=lic, action=action, public_key=public_key,
                          payload_hash=sha(canonical(payload)), expires_at=timezone.now()+timedelta(seconds=settings.CHALLENGE_SECONDS))
    challenge.message = f'licensing-v1\n{challenge.pk}\n{secrets.token_urlsafe(32)}\n{action}\n{challenge.payload_hash}'
    challenge.save()
    return {'challenge_id': str(challenge.pk), 'message': challenge.message,
            'expires_at': challenge.expires_at.isoformat()}


def consume(challenge_id, action, lic, public_key, payload, signature):
    challenge = Challenge.objects.select_for_update().filter(pk=challenge_id).first()
    if (not challenge or challenge.license_id != lic.pk or challenge.action != action or
        challenge.payload_hash != sha(canonical(payload)) or challenge.public_key != public_key):
        raise Failure('challenge_mismatch', 401)
    if challenge.consumed_at: raise Failure('challenge_replayed', 409)
    if challenge.expires_at <= timezone.now(): raise Failure('challenge_expired', 401)
    verify_signature(public_key, challenge.message, signature)
    challenge.consumed_at = timezone.now()
    challenge.save(update_fields=['consumed_at'])


def tokens(session):
    now = timezone.now()
    exp = min(now + timedelta(seconds=settings.ACCESS_SECONDS), session.expires_at,
              session.absolute_expires_at, session.license.expires_at or session.absolute_expires_at)
    claims = {'iss': settings.JWT_ISSUER, 'aud': settings.JWT_AUDIENCE, 'iat': now, 'nbf': now, 'exp': exp,
              'sub': str(session.license_id), 'sid': str(session.pk), 'did': str(session.device_id),
              'product': session_project(session).pk, 'scopes': session_project(session).scopes,
              'cnf': sha(canonical(session.device.public_key)), 'jti': secrets.token_hex(16)}
    access = jwt.encode(claims, signing_key(settings.JWT_PRIVATE_KEY), algorithm='EdDSA', headers={'kid': settings.JWT_KID})
    refresh = secrets.token_urlsafe(32)
    RefreshCredential.objects.create(digest=refresh_digest(refresh), session=session)
    return {'access_token': access, 'token_type': 'Bearer', 'expires_in': max(0, int((exp-now).total_seconds())),
            'refresh_token': refresh, 'refresh_expires_at': session.expires_at.isoformat(),
            'session_id': str(session.pk), 'device_id': str(session.device_id), 'product': session_project(session).pk}


def new_session(lic, device,project):
    now = timezone.now()
    active = ClientSession.objects.filter(license=lic, revoked_at=None, expires_at__gt=now, absolute_expires_at__gt=now)
    # One session per device. Explicit license+proof login replaces that device's previous session,
    # allowing recovery from a lost activation/refresh response without exceeding concurrency limits.
    active.filter(device=device,project_id=project).update(revoked_at=now)
    if active.count() >= lic.max_sessions: raise Failure('session_limit', 409)
    session = ClientSession.objects.create(license=lic, device=device,project_id=project,
              absolute_expires_at=now+timedelta(seconds=settings.SESSION_ABSOLUTE_SECONDS),
              expires_at=now+timedelta(seconds=settings.REFRESH_SECONDS))
    return tokens(session)


def execute(action, payload, bearer, challenge_id, signature, ip):
    lic, public_key, binding = context(action, payload, bearer)
    limit('license', lic.pk, 120)
    assess(lic, ip) # External I/O happens before holding database locks.
    result = None
    with transaction.atomic():
        lic = License.objects.select_for_update().select_related('product').get(pk=lic.pk)
        state(lic)
        if action in ('activate','session') and not project_allowed(lic,payload['product']):raise Failure('product_denied',403)
        consume(challenge_id, action, lic, public_key, payload, signature)
        now = timezone.now()
        if action == 'activate':
            thumb = sha(canonical(public_key))
            device = Device.objects.filter(license=lic, thumbprint=thumb).first()
            if device and device.revoked_at: raise Failure('device_denied', 403)
            if device is None:
                if lic.devices.filter(revoked_at=None).count() >= lic.max_devices: raise Failure('device_limit', 409)
                device = Device.objects.create(license=lic, public_key=public_key, thumbprint=thumb)
                audit('device.enrolled', target=lic.pk, ip=ip)
            if lic.first_activated_at is None:
                lic.first_activated_at = now
                if lic.duration_days:
                    calculated = now+timedelta(days=lic.duration_days)
                    lic.expires_at = min(lic.expires_at, calculated) if lic.expires_at else calculated
                lic.save()
            result = new_session(lic, device,payload['product'])
        elif action == 'session':
            device = Device.objects.get(pk=binding.pk, license=lic)
            if device.revoked_at: raise Failure('device_denied', 403)
            result = new_session(lic, device,payload['product'])
        else:
            session = ClientSession.objects.select_for_update().select_related('device').get(pk=binding.pk, license=lic)
            session.license = lic
            live_session(session)
            if action == 'renew':
                cred = RefreshCredential.objects.select_for_update().get(digest=refresh_digest(payload['refresh_token']), session=session)
                if cred.used_at:
                    session.revoked_at = now
                    session.save(update_fields=['revoked_at'])
                    audit('session.refresh_reuse', target=lic.pk, ip=ip)
                    result = Failure('refresh_reused', 401) # Commit revocation before raising.
                else:
                    cred.used_at = now
                    cred.save(update_fields=['used_at'])
                    session.expires_at = min(now+timedelta(seconds=settings.REFRESH_SECONDS), session.absolute_expires_at)
                    session.save(update_fields=['expires_at'])
                    result = tokens(session)
            elif action == 'logout':
                session.revoked_at = now
                session.save(update_fields=['revoked_at'])
                audit('session.logout', target=lic.pk, ip=ip)
                result = {'revoked': True}
            else:
                if payload['scope'] not in session_project(session).scopes: raise Failure('scope_denied', 403)
                result = {'authorized': True, 'license_id': str(lic.pk), 'product': session_project(session).pk,
                          'scope': payload['scope'], 'valid_until': min(session.expires_at, session.absolute_expires_at,
                              lic.expires_at or session.absolute_expires_at, now+timedelta(seconds=settings.ACCESS_SECONDS)).isoformat()}
    if isinstance(result, Failure): raise result
    return result
