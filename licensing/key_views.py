from .ui_errors import describe
import time
import uuid
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.db import transaction,IntegrityError
from django.http import JsonResponse
from django.shortcuts import render,redirect
from django.utils import timezone
from django.views.decorators.http import require_http_methods,require_POST
from .admin_auth import guard
from .admin_keys import authenticate_key,begin_session,issue,revoke
from .admin_services import idempotent
from .forms import AdminKeyForm,StaffForm,StaffChangeForm
from .models import AdminAccessKey,AdminUser,SetupGate
from .rate import limit
from .security import audit,Failure

def throttle(request):
    limit('admin-ip',request.client_ip,20,300)
    limit('admin-global','all',100,300)

@require_http_methods(['GET','POST'])
def login_view(request):
    form=AdminKeyForm(request.POST or None)
    if request.method=='POST':
        try:
            throttle(request)
            credential=authenticate_key(form.cleaned_data['access_key']) if form.is_valid() else None
            if credential:
                begin_session(request,credential)
                audit('admin.login',actor=credential.user_id,ip=request.client_ip)
                return redirect('dashboard')
            audit('admin.login_failed',ip=request.client_ip)
            form.add_error(None,'That administrator key was not accepted.')
        except Failure as error:form.add_error(None,describe(error.code))
    return render(request,'login.html',{'title':'Welcome back','form':form})

@guard()
@require_http_methods(['GET','POST'])
def reauth(request):
    form=AdminKeyForm(request.POST or None)
    if request.method=='POST':
        try:
            throttle(request)
            credential=authenticate_key(form.cleaned_data['access_key'],request.user.pk) if form.is_valid() else None
            if credential:
                request.session.cycle_key();request.session['reauth']=time.time()
                audit('admin.reauthenticated',actor=request.user.pk,ip=request.client_ip)
                messages.success(request,'Access confirmed for five minutes. Continue your action.')
                return redirect('dashboard')
            form.add_error(None,'Enter your own active administrator key.')
        except Failure as error:form.add_error(None,describe(error.code))
    return render(request,'login.html',{'title':'Confirm it’s you','form':form,'reauthenticating':True})

@require_POST
def sign_out(request):
    if request.user.is_authenticated:audit('admin.logout',actor=request.user.pk,ip=request.client_ip)
    logout(request);return redirect('login')

@guard(('owner',),recent=True)
@require_http_methods(['GET','POST'])
def staff(request):
    form=StaffForm(request.POST or None)
    change=StaffChangeForm(request.POST or None)
    result={}
    if request.method=='POST':
        selected=change if request.POST.get('change')=='yes' else form
        if selected.is_valid():
            def operation():
                SetupGate.objects.select_for_update().get(pk=1)
                data=selected.cleaned_data
                if selected is form:
                    user=AdminUser(username=data['username'],email=data['email'],role=data['role'],is_active=True)
                    user.set_unusable_password();user.save();user.products.set(data['products'])
                    key,credential=issue(user)
                    audit('admin.key_issued',actor=request.user.pk,target=user.pk,ip=request.client_ip,role=user.role)
                    return {'user_id':user.pk,'admin_key':key}
                user=AdminUser.objects.select_for_update().get(pk=data['user_id'])
                action=data['action']
                if user.pk==request.user.pk and action in ('disable','role','rotate_key'):raise Failure('self_change_denied',409)
                if user.role=='owner' and action in ('disable','role') and AdminUser.objects.filter(role='owner',is_active=True).count()<=1:raise Failure('last_owner',409)
                if action=='disable':
                    revoke(user);user.is_active=False
                elif action=='role':user.role=data['role'];user.products.set(data['products']);user.auth_epoch+=1
                elif action=='revoke_sessions':user.auth_epoch+=1
                elif action=='rotate_key':
                    revoke(user);user.is_active=True;key,credential=issue(user)
                user.save()
                audit('admin.'+action,actor=request.user.pk,target=user.pk,ip=request.client_ip,role=user.role)
                return {'user_id':user.pk,**({'admin_key':key} if action=='rotate_key' else {})}
            try:
                fp={k:[str(p.pk) for p in v] if k=='products' else str(v) for k,v in selected.cleaned_data.items()}
                result=idempotent(request.user,request.POST.get('idempotency_key',''),{'staff':fp,'change':selected is change},operation)
                messages.success(request,'Administrator access updated.')
            except (IntegrityError,AdminUser.DoesNotExist):selected.add_error(None,'Account unavailable.')
            except Failure as error:selected.add_error(None,describe(error.code))
    return render(request,'page.html',{'title':'Team access','form':form,'change_form':change,
        'staff':AdminUser.objects.all().order_by('id'),'admin_key':result.get('admin_key'),'idem':str(uuid.uuid4())})

@guard(recent=True)
@require_http_methods(['GET','POST'])
def rotate_own_key(request):
    key=None
    replayed=False
    if request.method=='POST':
        def operation():
            user=AdminUser.objects.select_for_update().get(pk=request.user.pk)
            revoke(user);key,credential=issue(user)
            audit('admin.key_rotated',actor=user.pk,ip=request.client_ip)
            return {'admin_key':key,'credential_id':str(credential.pk)}
        try:
            result=idempotent(request.user,request.POST.get('idempotency_key',''),{'rotate_own':request.user.pk},operation)
            key=result.get('admin_key');replayed=result['replayed']
            if not replayed:begin_session(request,AdminAccessKey.objects.select_related('user').get(pk=result['credential_id']))
        except Failure as error:messages.error(request,describe(error.code))
    return render(request,'rotate_key.html',{'title':'Your access key','admin_key':key,'replayed':replayed,'idem':str(uuid.uuid4())})
