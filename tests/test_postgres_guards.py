import pytest
from django.db import connection,transaction,DatabaseError
from licensing.models import AuditEvent,Device,ClientSession
from licensing.security import new_license
from datetime import timedelta
from django.utils import timezone

pytestmark=[pytest.mark.postgres,pytest.mark.django_db]


def test_audit_is_append_only():
    if connection.vendor!='postgresql':pytest.skip('PostgreSQL trigger required')
    event=AuditEvent.objects.create(event='test')
    with pytest.raises(DatabaseError),transaction.atomic():AuditEvent.objects.filter(pk=event.pk).update(event='tampered')
    with pytest.raises(DatabaseError),transaction.atomic():AuditEvent.objects.filter(pk=event.pk).delete()
    assert AuditEvent.objects.get(pk=event.pk).event=='test'


def test_database_caps_even_without_service(license_pair,device_key):
    if connection.vendor!='postgresql':pytest.skip('PostgreSQL triggers required')
    _,lic=license_pair;_,public=device_key
    lic.max_devices=1;lic.max_sessions=1;lic.save()
    device=Device.objects.create(license=lic,thumbprint='a'*64,public_key=public)
    with pytest.raises(DatabaseError),transaction.atomic():Device.objects.create(license=lic,thumbprint='b'*64,public_key=public)
    now=timezone.now();values={'license':lic,'device':device,'expires_at':now+timedelta(hours=1),'absolute_expires_at':now+timedelta(days=7)}
    ClientSession.objects.create(**values)
    with pytest.raises(DatabaseError),transaction.atomic():ClientSession.objects.create(**values)
