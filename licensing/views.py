import csv
import io
import time
import uuid
import re
from django.conf import settings
from django.contrib import messages
from django.db import connection
from django.db.models import Q
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST, require_http_methods
from . import forms
from .admin_auth import guard
from .admin_services import visible, serialized, idempotent, create_licenses, mutate
from .api import read_json
from .models import Policy, Product, AuditEvent
from .rate import connection as redis_connection
from .rate import backend as rate_backend
from .security import Failure, audit
from .ui_errors import describe


def page(request, title, form=None, **context):
    return render(request,'page.html',dict(title=title,form=form,idem=str(uuid.uuid4()),**context))


def health(request):
    try:
        with connection.cursor() as cursor: cursor.execute('SELECT 1')
        if rate_backend() == 'redis': redis_connection(settings.REDIS_URL).ping()
        return JsonResponse({'status':'ok'})
    except Exception: return JsonResponse({'status':'unavailable'},status=503)


@guard()
@require_http_methods(['GET','POST'])
def dashboard(request):
    licenses=visible(request.user).select_related('product').prefetch_related('projects').order_by('-created_at')
    if request.method=='POST':
        search=request.POST.get('q','')[:120]
        if re.search(r'[0-9]{32}',search): return HttpResponse('Use masked last four digits or customer reference.',status=400)
        request.session['license_filters']={'q':search,'status':request.POST.get('status','')[:12],
            'product':request.POST.get('product','')[:48],'expired':request.POST.get('expired')=='yes'}
        return redirect('licenses')
    filters=request.session.get('license_filters',{})
    search=filters.get('q','')
    status=filters.get('status','')
    product=filters.get('product','')
    if search:
        licenses=licenses.filter(Q(customer_ref__icontains=search)|Q(masked__icontains=search))
    if status in ('active','suspended','revoked'): licenses=licenses.filter(status=status)
    if filters.get('expired'): licenses=licenses.filter(expires_at__lte=timezone.now())
    if product: licenses=licenses.filter(Q(product_id=product)|Q(projects__pk=product)).distinct()
    from django.core.paginator import Paginator
    pagination=Paginator(licenses,50).get_page(request.GET.get('page'))
    return render(request,'dashboard.html',{'licenses':pagination,'q':search,'status':status,'product':product,
        'expired':filters.get('expired',False),'idem':str(uuid.uuid4())})


def create_handler(request,data,key):
    form=forms.CreateLicenseForm(data,user=request.user)
    if set(data)-set(form.fields)-{'csrfmiddlewaretoken','idempotency_key'}: raise Failure('invalid_request')
    if not form.is_valid(): raise Failure('invalid_request')
    fingerprint={k:str(v) for k,v in form.cleaned_data.items()}
    return idempotent(request.user,key,{'operation':'create',**fingerprint},lambda:create_licenses(request.user,form.cleaned_data,request.client_ip))


@guard(('owner','administrator'),recent=True)
@require_http_methods(['GET','POST'])
def license_new(request):
    form=forms.CreateLicenseForm(request.POST or None,user=request.user)
    if request.method=='POST' and form.is_valid():
        try:
            result=create_handler(request,request.POST,request.POST.get('idempotency_key',''))
            return page(request,'License creation result',keys=result.get('keys'),result=result)
        except Failure as error: form.add_error(None,describe(error.code))
    return page(request,'Create licenses',form)


@guard()
@require_http_methods(['GET','POST'])
def license_detail(request,license_id):
    lic=get_object_or_404(visible(request.user).select_related('product'),pk=license_id)
    form=forms.MutationForm(request.POST or None)
    form.fields['projects'].queryset=Product.objects.all() if request.user.role=='owner' else request.user.products.all()
    if request.method=='POST' and form.is_valid():
        try:
            if form.cleaned_data['action'] != 'notes' and time.time()-request.session.get('reauth',0)>settings.REAUTH_SECONDS:
                return redirect('reauth')
            result=idempotent(request.user,request.POST.get('idempotency_key',''),
                {'operation':str(license_id),**{k:str(v) for k,v in form.cleaned_data.items()}},
                lambda:mutate(request.user,license_id,form.cleaned_data,request.client_ip))
            messages.success(request,'Mutation accepted.'+(' Previously applied.' if result['replayed'] else ''))
            return redirect('license_detail',license_id=license_id)
        except Failure as error: form.add_error(None,describe(error.code))
    if request.method=='GET':
        form=forms.MutationForm(initial={'notes':lic.notes,'customer_ref':lic.customer_ref,
            'max_devices':lic.max_devices,'max_sessions':lic.max_sessions,'projects':lic.projects.all()})
        form.fields['projects'].queryset=Product.objects.all() if request.user.role=='owner' else request.user.products.all()
    if request.user.role=='support':form.fields['action'].choices=[('notes','Update notes')]
    return render(request,'license_detail.html',{'title':lic.masked,'form':form,'license':lic,'devices':lic.devices.all(),
        'sessions':lic.clientsession_set.all().order_by('-created_at')[:100],
        'events':AuditEvent.objects.filter(target=str(lic.pk)).order_by('-at')[:100],'idem':str(uuid.uuid4())})


@guard(('owner',),recent=True)
@require_http_methods(['GET','POST'])
def policy(request):
    instance,_=Policy.objects.get_or_create(pk=1)
    form=forms.PolicyForm(request.POST or None,instance=instance)
    if request.method=='POST' and form.is_valid():
        def operation():
            form.save(); audit('policy.changed',actor=request.user.pk,ip=request.client_ip)
            return {'updated':True}
        try:
            idempotent(request.user,request.POST.get('idempotency_key',''),{'policy':form.cleaned_data},operation)
            return redirect('policy')
        except Failure as error: form.add_error(None,describe(error.code))
    return page(request,'License policy',form)


@guard()
def audit_view(request):
    events=AuditEvent.objects.order_by('-at')
    if request.user.role!='owner': events=events.filter(target__in=[str(v) for v in visible(request.user).values_list('pk',flat=True)])
    return page(request,'Security audit',events=events[:200])


def safe_csv(value):
    text=str(value or '')
    return "'"+text if text.lstrip().startswith(('=','+','-','@','\t','\r')) else text


@guard(('owner','administrator'),recent=True)
@require_POST
def export(request):
    # Exports require CSRF, reauthentication and idempotency. No full keys exist to export.
    def operation():
        audit('license.exported',actor=request.user.pk,ip=request.client_ip,count=visible(request.user).count())
        return {'export':True}
    try: idempotent(request.user,request.POST.get('idempotency_key',''),{'operation':'export'},operation)
    except Failure as error: return JsonResponse({'error':{'code':error.code}},status=error.status)
    output=io.StringIO(); writer=csv.writer(output)
    writer.writerow(['id','masked','product','status','customer_ref','expires_at'])
    for lic in visible(request.user).iterator(chunk_size=500):
        writer.writerow([safe_csv(v) for v in (lic.pk,lic.masked,lic.product_id,lic.status,lic.customer_ref,lic.expires_at)])
    response=HttpResponse(output.getvalue(),content_type='text/csv')
    response['Content-Disposition']='attachment; filename="licenses.csv"'
    return response


@guard()
@require_http_methods(['GET','POST'])
def admin_collection(request):
    try:
        if request.method=='GET': return JsonResponse({'licenses':[serialized(v) for v in visible(request.user).order_by('-created_at')[:100]]})
        if request.user.role=='support': raise Failure('permission_denied',403)
        if time.time()-request.session.get('reauth',0)>settings.REAUTH_SECONDS: raise Failure('reauth_required',403)
        return JsonResponse(create_handler(request,read_json(request),request.headers.get('Idempotency-Key','')),status=201)
    except Failure as error: return JsonResponse({'error':{'code':error.code}},status=error.status)


@guard()
@require_http_methods(['GET','POST'])
def admin_item(request,license_id):
    try:
        if request.method=='GET':
            lic=visible(request.user).filter(pk=license_id).first()
            if not lic: raise Failure('not_found',404)
            return JsonResponse({'license':serialized(lic),'devices':[{'id':str(d.pk),'revoked':bool(d.revoked_at),'created_at':d.created_at.isoformat()} for d in lic.devices.all()],
                'sessions':[{'id':str(s.pk),'device_id':str(s.device_id),'revoked':bool(s.revoked_at),'expires_at':s.expires_at.isoformat()} for s in lic.clientsession_set.all().order_by('-created_at')[:100]]})
        data=read_json(request)
        form=forms.MutationForm(data)
        if set(data)-set(form.fields) or not form.is_valid(): raise Failure('invalid_request')
        if form.cleaned_data['action']!='notes' and time.time()-request.session.get('reauth',0)>settings.REAUTH_SECONDS: raise Failure('reauth_required',403)
        result=idempotent(request.user,request.headers.get('Idempotency-Key',''),{'operation':str(license_id),**{k:str(v) for k,v in form.cleaned_data.items()}},lambda:mutate(request.user,license_id,form.cleaned_data,request.client_ip))
        return JsonResponse(result)
    except Failure as error: return JsonResponse({'error':{'code':error.code}},status=error.status)


def error400(request,exception=None): return JsonResponse({'error':{'code':'invalid_request'}},status=400)
def error403(request,exception=None): return JsonResponse({'error':{'code':'permission_denied'}},status=403)
def error404(request,exception=None): return JsonResponse({'error':{'code':'not_found'}},status=404)
def error500(request): return JsonResponse({'error':{'code':'internal_error'}},status=500)
