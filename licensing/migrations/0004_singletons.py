from django.db import migrations
def seed(apps,schema_editor):
    apps.get_model('licensing','SetupGate').objects.get_or_create(pk=1)
    apps.get_model('licensing','Policy').objects.get_or_create(pk=1)
class Migration(migrations.Migration):
    dependencies=[('licensing','0003_database_guards')]
    operations=[migrations.RunPython(seed,migrations.RunPython.noop)]
