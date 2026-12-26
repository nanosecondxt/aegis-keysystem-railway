from django.core.management.base import BaseCommand,CommandError
from django.db import transaction
from licensing.admin_keys import issue,revoke
from licensing.models import AdminUser,SetupGate
from licensing.security import audit

class Command(BaseCommand):
    help='Render-shell recovery: issue a replacement administrator key and revoke the old key/sessions.'
    def add_arguments(self,p):p.add_argument('username')
    def handle(self,*args,**options):
        with transaction.atomic():
            SetupGate.objects.select_for_update().get(pk=1)
            try:user=AdminUser.objects.select_for_update().get(username=options['username'])
            except AdminUser.DoesNotExist:raise CommandError('Administrator not found')
            revoke(user);user.is_active=True;user.save(update_fields=['is_active'])
            key,_=issue(user)
            audit('admin.operator_key_recovery',actor='render-operator',target=user.pk)
        self.stdout.write('Replacement admin key (shown once; keep private):')
        self.stdout.write(key)
