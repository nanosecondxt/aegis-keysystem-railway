from datetime import timedelta
from django.core.management.base import BaseCommand
from django.conf import settings
from django.contrib.sessions.models import Session
from django.utils import timezone
from licensing.models import Challenge, ClientSession, Idempotency, RateBucket


class Command(BaseCommand):
    help='Delete expired operational records. Audit retention uses the separate privileged SQL procedure.'
    def handle(self,*args,**options):
        now=timezone.now()
        RateBucket.objects.filter(expires_at__lt=now).delete()
        Challenge.objects.filter(expires_at__lt=now-timedelta(days=1)).delete()
        ClientSession.objects.filter(absolute_expires_at__lt=now-timedelta(days=7)).delete()
        # Idempotency records persist for 30 days; callers must not retry older operations.
        Idempotency.objects.filter(created_at__lt=now-timedelta(days=30)).delete()
        Session.objects.filter(expire_date__lt=now).delete()
        self.stdout.write('Expired operational records removed')
