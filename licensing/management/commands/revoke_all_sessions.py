from django.core.management.base import BaseCommand
from django.contrib.sessions.models import Session
from django.db import transaction
from django.db.models import F
from django.utils import timezone
from licensing.models import AdminUser,ClientSession
from licensing.security import audit

class Command(BaseCommand):
    help='Incident response: revoke all browser and customer sessions.'
    def handle(self,*args,**options):
        with transaction.atomic():
            AdminUser.objects.update(auth_epoch=F('auth_epoch')+1)
            Session.objects.all().delete()
            count=ClientSession.objects.filter(revoked_at=None).update(revoked_at=timezone.now())
            audit('security.sessions_revoked',actor='operator',count=count)
        self.stdout.write('All browser and customer sessions revoked')
