import ipaddress
import secrets
import time
from django.conf import settings
from django.http import JsonResponse
from django.contrib.auth import logout


class EdgeMiddleware:
    """Managed platform ingress. Trust addresses only from configured proxy CIDRs."""
    def __init__(self,get_response): self.get_response=get_response
    def __call__(self,request):
        try: peer=ipaddress.ip_address(request.META.get('REMOTE_ADDR','127.0.0.1'))
        except ValueError: return JsonResponse({'error':{'code':'invalid_forwarding'}},status=400)
        networks=[ipaddress.ip_network(v) for v in settings.TRUSTED_PROXY_CIDRS]
        trusted=lambda address:any(address in network for network in networks)
        address=peer
        if trusted(peer):
            raw=request.META.get('HTTP_X_FORWARDED_FOR','')
            if not raw or len(raw)>2048:return JsonResponse({'error':{'code':'invalid_forwarding'}},status=400)
            try: chain=[ipaddress.ip_address(v.strip()) for v in raw.split(',')]
            except ValueError:return JsonResponse({'error':{'code':'invalid_forwarding'}},status=400)
            for candidate in reversed(chain):
                if not trusted(address):break
                address=candidate
        request.client_ip=str(address)
        request.client_ip_verified=address!=peer
        if settings.PRODUCTION:
            # Managed platform public ingress enforces HTTPS; ignore caller scheme headers.
            request.META['wsgi.url_scheme']='https';request.META['HTTPS']='on'
        for name in ('HTTP_X_FORWARDED_FOR','HTTP_X_FORWARDED_PROTO','HTTP_FORWARDED','HTTP_CF_CONNECTING_IP',
                     'HTTP_X_ORIGIN_SECRET','HTTP_X_VERIFIED_CLIENT_IP'):
            request.META.pop(name,None)
        return self.get_response(request)


class BrowserSecurityMiddleware:
    def __init__(self, get_response): self.get_response = get_response
    def __call__(self, request):
        now = time.time()
        if request.user.is_authenticated:
            from .models import AdminAccessKey
            import uuid
            try: credential_id=uuid.UUID(request.session.get('credential_id',''))
            except (ValueError,TypeError,AttributeError): credential_id=None
            key_valid=bool(credential_id and AdminAccessKey.objects.filter(pk=credential_id,user=request.user,revoked_at=None).exists())
            invalid = (not key_valid or request.session.get('epoch') != request.user.auth_epoch or
                       now - request.session.get('last_seen', 0) > settings.ADMIN_IDLE_SECONDS or
                       now - request.session.get('signed_in', 0) > 8 * 3600)
            if invalid: logout(request)
            else: request.session['last_seen'] = now
        response = self.get_response(request)
        response['Content-Security-Policy'] = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        response['Cache-Control'] = 'no-store'
        response['X-Content-Type-Options'] = 'nosniff'
        response['Referrer-Policy'] = 'no-referrer'
        return response
