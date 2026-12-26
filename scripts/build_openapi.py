"""Generate the versioned API contract from the customer request validators."""
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from licensing.schemas import PAYLOADS,PUBLIC_KEY,UUID,PRODUCT,KEY,obj

DATE={'type':'string','format':'date-time'}
TEXT={'type':'string'}
BOOL={'type':'boolean'}
error=obj({'error':obj({'code':{'type':'string','pattern':'^[a-z_]{1,64}$'}})})
token=obj({'access_token':TEXT,'token_type':{'const':'Bearer'},'expires_in':{'type':'integer','minimum':0,'maximum':120},
           'refresh_token':{'type':'string','pattern':'^[A-Za-z0-9_-]{43}$'},'refresh_expires_at':DATE,
           'session_id':UUID,'device_id':UUID,'product':PRODUCT})
challenge=obj({'challenge_id':UUID,'message':TEXT,'expires_at':DATE})
authorize=obj({'authorized':{'const':True},'license_id':UUID,'product':PRODUCT,'scope':TEXT,'valid_until':DATE})
record=obj({'id':UUID,'masked':TEXT,'product':PRODUCT,'projects':{'type':'array','items':PRODUCT},'status':{'enum':['active','suspended','revoked']},
            'expires_at':{'anyOf':[DATE,{'type':'null'}]},'first_activated_at':{'anyOf':[DATE,{'type':'null'}]},
            'duration_days':{'type':['integer','null'],'minimum':1},'max_devices':{'type':'integer','minimum':1},
            'max_sessions':{'type':'integer','minimum':1},'customer_ref':TEXT,'notes':TEXT,'reset_count':{'type':'integer','minimum':0}})
device=obj({'id':UUID,'revoked':BOOL,'created_at':DATE})
session=obj({'id':UUID,'device_id':UUID,'revoked':BOOL,'expires_at':DATE})
def response(schema,description='Success'):
    return {'description':description,'content':{'application/json':{'schema':schema}}}
def post(schema,result,security=None,status='200'):
    return {'requestBody':{'required':True,'content':{'application/json':{'schema':schema}}},
            'security':security or [],'responses':{status:response(result),'default':response(error,'Error')}}
paths={'/api/v1/challenges':{'post':post({'oneOf':[obj({'action':{'const':a},'payload':p}) for a,p in PAYLOADS.items()]},challenge)}}
for action,path in [('activate','activate'),('session','sessions'),('renew','sessions/renew'),('authorize','authorize'),('logout','logout')]:
    proof=obj({'payload':PAYLOADS[action],'challenge_id':UUID,'signature':{'type':'string','pattern':'^[A-Za-z0-9_-]{86}$'}})
    paths['/api/v1/'+path]={'post':post(proof,authorize if action=='authorize' else obj({'revoked':{'const':True}}) if action=='logout' else token,
                                     [{'access':[]}] if action in ('authorize','logout') else None)}
creation=obj({'product':PRODUCT,'projects':{'type':'array','items':PRODUCT,'minItems':1,'maxItems':100},'customer_ref':{'type':'string','maxLength':120},'notes':{'type':'string','maxLength':2000},
              'duration_days':{'type':['integer','null'],'minimum':1},'expires_at':{'anyOf':[DATE,{'type':'null'}]},
              'max_devices':{'type':'integer','minimum':1},'max_sessions':{'type':'integer','minimum':1},
              'count':{'type':'integer','minimum':1,'maximum':100}},['max_devices','max_sessions','count'])
creation['anyOf']=[{'required':['product']},{'required':['projects']}]
mutation=obj({'action':{'enum':['notes','suspend','resume','revoke','renew','reset','revoke_sessions','network_override','limits','projects']},
              'projects':{'type':'array','items':PRODUCT,'minItems':1},
              'reason':{'enum':['customer_request','suspected_abuse','lost_device','billing','maintenance','security_incident','correction']},
              'notes':{'type':'string','maxLength':2000},'customer_ref':{'type':'string','maxLength':120},
              'expires_at':DATE,'device_id':UUID,'session_id':UUID,'override_hours':{'type':'integer','minimum':1,'maximum':168},
              'max_devices':{'type':'integer','minimum':1},'max_sessions':{'type':'integer','minimum':1}},['action','reason'])
admin_security=[{'adminSession':[],'csrf':[]}]
creation_result=obj({'licenses':{'type':'array','items':record},'keys':{'type':'array','items':KEY},'replayed':BOOL},['licenses','replayed'])
paths['/api/v1/admin/licenses']={
    'get':{'security':[{'adminSession':[]}],'responses':{'200':response(obj({'licenses':{'type':'array','items':record}})),'default':response(error)}},
    'post':post(creation,creation_result,admin_security,'201')}
paths['/api/v1/admin/licenses/{license_id}']={
    'parameters':[{'name':'license_id','in':'path','required':True,'schema':UUID}],
    'get':{'security':[{'adminSession':[]}],'responses':{'200':response(obj({'license':record,'devices':{'type':'array','items':device},'sessions':{'type':'array','items':session}})),'default':response(error)}},
    'post':post(mutation,obj({'license':record,'replayed':BOOL}),admin_security)}
for path in ('/api/v1/admin/licenses','/api/v1/admin/licenses/{license_id}'):
    paths[path]['post']['parameters']=[{'name':'Idempotency-Key','in':'header','required':True,'schema':UUID}]
document={'openapi':'3.1.0','info':{'title':'Licensing API','version':'1.0.0',
    'description':'See API.md for proof binding, action-dependent fields, reauthentication and lifecycle rules.'},
    'servers':[{'url':'https://license.example.com'}],
    'components':{'securitySchemes':{'access':{'type':'http','scheme':'bearer','bearerFormat':'JWT'},
        'adminSession':{'type':'apiKey','in':'cookie','name':'__Host-admin'},
        'csrf':{'type':'apiKey','in':'header','name':'X-CSRFToken'}}},'paths':paths}
target=Path(__file__).resolve().parents[1]/'docs'/'openapi.json'
target.write_text(json.dumps(document,indent=2)+'\n',encoding='utf-8')
print('Wrote docs/openapi.json')
