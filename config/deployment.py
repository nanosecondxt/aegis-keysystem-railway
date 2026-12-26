import os
from urllib.parse import urlsplit,urlunsplit,quote
from .derived import defaults

def runtime_database_url():
    parsed=urlsplit(os.environ['DATABASE_URL'])
    password=defaults()['RUNTIME_DB_PASSWORD']
    host=parsed.hostname
    if ':' in host:host='['+host+']'
    authority='licensing_runtime:'+quote(password,safe='')+'@'+host+(f':{parsed.port}' if parsed.port else '')
    return urlunsplit((parsed.scheme,authority,parsed.path,parsed.query,parsed.fragment))
