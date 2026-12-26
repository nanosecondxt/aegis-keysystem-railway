from .ui_errors import describe
import json
import time
import uuid
import io,zipfile
from pathlib import Path
from django.conf import settings
from django.contrib import messages
from django.db.models import Count
from django.http import JsonResponse,HttpResponse
from django.shortcuts import render,redirect,get_object_or_404
from django.views.decorators.http import require_http_methods
from .admin_auth import guard
from .admin_services import visible,idempotent
from .forms import ProjectForm
from .models import Product,License,AuditEvent,Device,ClientSession
from .security import audit,Failure

def projects_for(user):return Product.objects.all() if user.role=='owner' else user.products.all()

@guard()
def overview(request):
    from django.utils import timezone
    qs=visible(request.user)
    now=timezone.now()
    active=qs.filter(status='active').filter(expires_at__isnull=True).count()+qs.filter(status='active',expires_at__gt=now).count()
    projects=projects_for(request.user).order_by('name')
    ids=list(qs.values_list('pk',flat=True))
    events=AuditEvent.objects.order_by('-at')[:6] if request.user.role=='owner' else AuditEvent.objects.filter(target__in=[str(v) for v in ids]).order_by('-at')[:6]
    return render(request,'overview.html',{'title':'Overview','total':qs.count(),'active_count':active,
        'project_count':projects.count(),'device_count':Device.objects.filter(license_id__in=ids,revoked_at=None).count(),
        'projects':projects[:4],'recent':qs.select_related('product').prefetch_related('projects').order_by('-created_at')[:5],'events':events,
        'active_sessions':ClientSession.objects.filter(license_id__in=ids,revoked_at=None,expires_at__gt=now,absolute_expires_at__gt=now).count()})

@guard()
def project_list(request):
    projects=projects_for(request.user).order_by('name')
    return render(request,'projects.html',{'title':'Projects','projects':projects})

@guard(('owner',),recent=True)
@require_http_methods(['GET','POST'])
def project_new(request):
    form=ProjectForm(request.POST or None)
    if request.method=='POST' and form.is_valid():
        def operation():
            project=form.save(commit=False);project.scopes=form.cleaned_data['scope_list'];project.save()
            audit('project.created',actor=request.user.pk,target=project.pk,ip=request.client_ip)
            return {'project':project.pk}
        try:
            result=idempotent(request.user,request.POST.get('idempotency_key',''),{'create_project':{k:str(v) for k,v in form.cleaned_data.items()}},operation)
            return redirect('project_detail',slug=result['project'])
        except Failure as error:form.add_error(None,describe(error.code))
    return render(request,'page.html',{'title':'Create project','form':form,'idem':str(uuid.uuid4())})

@guard()
@require_http_methods(['GET','POST'])
def project_detail(request,slug):
    project=get_object_or_404(projects_for(request.user),pk=slug)
    form=ProjectForm(request.POST or None,instance=project,initial={'scope_list':','.join(project.scopes)})
    form.fields['slug'].disabled=True
    if request.method=='POST':
        if request.user.role!='owner':return JsonResponse({'error':{'code':'permission_denied'}},status=403)
        if time.time()-request.session.get('reauth',0)>settings.REAUTH_SECONDS:return redirect('reauth')
        if form.is_valid():
            def operation():
                saved=form.save(commit=False);saved.scopes=form.cleaned_data['scope_list'];saved.save()
                audit('project.updated',actor=request.user.pk,target=saved.pk,ip=request.client_ip)
                return {'project':saved.pk}
            try:
                idempotent(request.user,request.POST.get('idempotency_key',''),{'edit_project':{k:str(v) for k,v in form.cleaned_data.items()}},operation)
                messages.success(request,'Project settings saved.');return redirect('project_detail',slug=slug)
            except Failure as error:form.add_error(None,describe(error.code))
    return render(request,'project_detail.html',{'title':project.name,'project':project,'form':form,
        'licenses':visible(request.user).filter(projects=project).order_by('-created_at')[:20],'idem':str(uuid.uuid4())})

@guard()
def customers(request):
    people=visible(request.user).exclude(customer_ref='').values('customer_ref').annotate(licenses=Count('id')).order_by('customer_ref')[:200]
    return render(request,'customers.html',{'title':'Customers','customers':people})

@guard()
def integration(request):
    projects=projects_for(request.user).order_by('name')
    project=projects.filter(pk=request.GET.get('project','')).first() or projects.first()
    slug=project.pk if project else 'your-project'
    snippet='''#include "licensing.hpp"

bool authorize_customer(const std::string& license_key) {
    auto http = std::make_shared<licensing::WinHttpTransport>(LORIGIN);
    licensing::Client client(http, PROJECT, L"LicenseControl.CustomerDevice.v1");
    try {
        client.activate(license_key);
        const bool allowed = client.authorize("resource:read");
        // Fetch protected resources through a server endpoint that also checks authorization.
        return allowed;
    } catch (const licensing::Error&) {
        return false; // Outage, expiration and revocation all deny new authorization.
    }
}
'''.replace('LORIGIN','L'+json.dumps(settings.PUBLIC_ORIGIN)).replace('PROJECTID',slug).replace('PROJECT',json.dumps(slug))
    if project and project.scopes:snippet=snippet.replace('client.authorize("resource:read")','client.authorize('+json.dumps(project.scopes[0])+')')
    return render(request,'integration.html',{'title':'C++ integration','projects':projects,'project':project,
        'snippet':snippet,'origin':settings.PUBLIC_ORIGIN})

@guard()
def sdk_download(request):
    output=io.BytesIO();root=Path(settings.BASE_DIR)/'client'
    with zipfile.ZipFile(output,'w',zipfile.ZIP_DEFLATED) as archive:
        for path in root.rglob('*'):
            if path.is_file() and 'build' not in path.relative_to(root).parts:
                archive.write(path,Path('aegis-cpp-sdk')/path.relative_to(root))
    response=HttpResponse(output.getvalue(),content_type='application/zip')
    response['Content-Disposition']='attachment; filename="aegis-cpp-sdk.zip"'
    return response
