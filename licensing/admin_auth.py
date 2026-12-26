import time
from functools import wraps
from django.shortcuts import redirect
from django.http import JsonResponse
from django.conf import settings
from .admin_keys import begin_session

def guard(roles=('owner','administrator','support'),recent=False):
    def decorate(fn):
        @wraps(fn)
        def wrapped(request,*args,**kwargs):
            api=request.path.startswith('/api/')
            error=None
            if not request.user.is_authenticated or not request.session.get('admin_authenticated'):error=('admin_auth_required',401)
            elif request.user.role not in roles:error=('permission_denied',403)
            elif recent and time.time()-request.session.get('reauth',0)>settings.REAUTH_SECONDS:error=('reauth_required',403)
            if error:
                if api or error[0]=='permission_denied':return JsonResponse({'error':{'code':error[0]}},status=error[1])
                return redirect('reauth' if error[0]=='reauth_required' else 'login')
            return fn(request,*args,**kwargs)
        return wrapped
    return decorate
