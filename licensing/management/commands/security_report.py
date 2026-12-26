import json
from datetime import timedelta
from django.core.management.base import BaseCommand,CommandError
from django.db.models import Count
from django.utils import timezone
from licensing.models import AuditEvent


class Command(BaseCommand):
    help='Emit redacted security metrics; exit nonzero when an alert threshold is exceeded.'
    def add_arguments(self,p):
        p.add_argument('--minutes',type=int,default=15)
        p.add_argument('--failed-logins',type=int,default=20)
        p.add_argument('--api-denials',type=int,default=200)
    def handle(self,*args,**o):
        if not 1<=o['minutes']<=1440:raise CommandError('Invalid window')
        rows=AuditEvent.objects.filter(at__gte=timezone.now()-timedelta(minutes=o['minutes'])).values('event').annotate(count=Count('id'))
        counts={r['event']:r['count'] for r in rows}
        alerts=[]
        if counts.get('admin.login_failed',0)>=o['failed_logins']:alerts.append('administrator_login_failures')
        if counts.get('api.denied',0)>=o['api_denials']:alerts.append('unusual_api_denials')
        for event in ('session.refresh_reuse','admin.operator_key_recovery','admin.key_rotated','admin.rotate_key','admin.key_issued','admin.role','policy.changed','network.outage'):
            if counts.get(event,0):alerts.append(event)
        self.stdout.write(json.dumps({'window_minutes':o['minutes'],'counts':counts,'alerts':alerts},sort_keys=True))
        if alerts:raise CommandError('Security alert thresholds exceeded; inspect the restricted audit dashboard')
