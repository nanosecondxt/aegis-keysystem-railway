from django.db import migrations

def forward(apps,schema_editor):
    License=apps.get_model('licensing','License')
    Session=apps.get_model('licensing','ClientSession')
    for lic in License.objects.all().iterator():lic.projects.add(lic.product_id)
    for session in Session.objects.select_related('license').filter(project=None).iterator():
        session.project_id=session.license.product_id;session.save(update_fields=['project'])

class Migration(migrations.Migration):
    dependencies=[('licensing','0005_clientsession_project_license_projects_and_more')]
    operations=[migrations.RunPython(forward,migrations.RunPython.noop)]
