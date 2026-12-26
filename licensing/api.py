import json
from functools import wraps
from django.db import DatabaseError
from django.conf import settings
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST
from .security import Failure, audit
from .rate import limit
from .schemas import CHALLENGE, PROOF, PAYLOADS, validate
from .services import make_challenge, execute


def read_json(request):
    if request.content_type != 'application/json': raise Failure('unsupported_media_type', 415)
    try:
        if int(request.META.get('CONTENT_LENGTH') or 0) > 32768: raise Failure('request_too_large', 413)
        def unique_object(pairs):
            result={}
            for key,value in pairs:
                if key in result: raise ValueError()
                result[key]=value
            return result
        value = json.loads(request.body, object_pairs_hook=unique_object,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict): raise ValueError()
        return value
    except (ValueError, UnicodeDecodeError, RecursionError): raise Failure('invalid_request') from None


def endpoint(fn):
    @csrf_exempt
    @wraps(fn)
    def wrapped(request, *args, **kwargs):
        try:
            if request.method != 'POST': raise Failure('method_not_allowed', 405)
            limit('ip', request.client_ip, settings.API_IP_RATE)
            return JsonResponse(fn(request, *args, **kwargs))
        except Failure as error:
            if error.status in (401, 403, 409, 429):
                audit('api.denied', ip=request.client_ip, reason=error.code)
            response = JsonResponse({'error': {'code': error.code}}, status=error.status)
            if error.status == 429: response['Retry-After'] = '60'
            return response
        except DatabaseError:
            return JsonResponse({'error': {'code': 'service_unavailable'}}, status=503)
    return wrapped


def bearer(request):
    header = request.headers.get('Authorization', '')
    return header[7:] if header.startswith('Bearer ') and len(header) <= 2055 else ''


@endpoint
def challenge(request):
    data = read_json(request)
    validate(CHALLENGE, data)
    validate(PAYLOADS[data['action']], data['payload'])
    return make_challenge(data['action'], data['payload'], bearer(request), request.client_ip)


@endpoint
def operation(request, action):
    data = read_json(request)
    validate(PROOF, data)
    validate(PAYLOADS[action], data['payload'])
    return execute(action, data['payload'], bearer(request), data['challenge_id'], data['signature'], request.client_ip)
