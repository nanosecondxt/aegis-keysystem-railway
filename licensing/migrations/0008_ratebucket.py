from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [('licensing', '0007_license_one_current_key_per_customer')]
    operations = [migrations.CreateModel(
        name='RateBucket',
        fields=[
            ('key', models.CharField(max_length=200, primary_key=True, serialize=False)),
            ('count', models.BigIntegerField(default=0)),
            ('expires_at', models.DateTimeField(db_index=True)),
        ],
    )]
