from django.urls import path
from licensing import api, views,key_views,project_views
urlpatterns = [
    path('healthz',views.health), path('',project_views.overview,name='dashboard'),
    path('licenses',views.dashboard,name='licenses'),
    path('login',key_views.login_view,name='login'),path('logout',key_views.sign_out,name='logout'),
    path('reauth',key_views.reauth,name='reauth'),path('access-key',key_views.rotate_own_key,name='access_key'),
    path('projects',project_views.project_list,name='projects'),path('projects/new',project_views.project_new,name='project_new'),
    path('projects/<slug:slug>',project_views.project_detail,name='project_detail'),
    path('customers',project_views.customers,name='customers'),path('integration',project_views.integration,name='integration'),
    path('integration/sdk.zip',project_views.sdk_download,name='sdk_download'),
    path('licenses/new',views.license_new,name='license_new'),
    path('licenses/<uuid:license_id>',views.license_detail,name='license_detail'),
    path('policy',views.policy,name='policy'),path('staff',key_views.staff,name='staff'),
    path('audit',views.audit_view,name='audit'),path('export',views.export,name='export'),
    path('api/v1/challenges',api.challenge),
    path('api/v1/activate',api.operation,{'action':'activate'}),
    path('api/v1/sessions',api.operation,{'action':'session'}),
    path('api/v1/sessions/renew',api.operation,{'action':'renew'}),
    path('api/v1/authorize',api.operation,{'action':'authorize'}),
    path('api/v1/logout',api.operation,{'action':'logout'}),
    path('api/v1/admin/licenses',views.admin_collection),
    path('api/v1/admin/licenses/<uuid:license_id>',views.admin_item)]
handler400='licensing.views.error400'
handler403='licensing.views.error403'
handler404='licensing.views.error404'
handler500='licensing.views.error500'
