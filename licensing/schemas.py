from jsonschema import Draft202012Validator, FormatChecker
from .security import Failure


def obj(fields, required=None):
    return {'type': 'object', 'properties': fields, 'required': list(fields) if required is None else required,
            'additionalProperties': False}

UUID = {'type': 'string', 'format': 'uuid', 'maxLength': 36}
PRODUCT = {'type': 'string', 'pattern': '^[a-z0-9_-]{1,48}$'}
KEY = {'type': 'string', 'pattern': '^[0-9]{32}$', 'minLength': 32, 'maxLength': 32}
PUBLIC_KEY = obj({'kty': {'const': 'EC'}, 'crv': {'const': 'P-256'},
                  'x': {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{43}$'},
                  'y': {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{43}$'}})
PAYLOADS = {
    'activate': obj({'license_key': KEY, 'product': PRODUCT, 'public_key': PUBLIC_KEY}),
    'session': obj({'license_key': KEY, 'product': PRODUCT, 'device_id': UUID}),
    'renew': obj({'refresh_token': {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{43}$'}}),
    'authorize': obj({'session_id': UUID, 'product': PRODUCT,
                      'scope': {'type': 'string', 'pattern': '^[a-z][a-z0-9:_-]{0,63}$'}}),
    'logout': obj({'session_id': UUID})}
CHALLENGE = obj({'action': {'enum': list(PAYLOADS)}, 'payload': {'type': 'object'}})
PROOF = obj({'payload': {'type': 'object'}, 'challenge_id': UUID,
             'signature': {'type': 'string', 'pattern': '^[A-Za-z0-9_-]{86}$'}})


def validate(schema, value):
    if not Draft202012Validator(schema, format_checker=FormatChecker()).is_valid(value):
        raise Failure('invalid_request')
