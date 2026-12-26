from django.core.management.base import BaseCommand, CommandError
from licensing.models import Product
from licensing.security import audit
import re


class Command(BaseCommand):
    help='Create/update a product and its scopes from a trusted deployment shell.'
    def add_arguments(self,parser):
        parser.add_argument('slug'); parser.add_argument('--name',required=True)
        parser.add_argument('--scopes',default='resource:read')
    def handle(self,*args,**o):
        scopes=o['scopes'].split(',')
        if not re.fullmatch('[a-z0-9_-]{1,48}',o['slug']) or any(not re.fullmatch('[a-z][a-z0-9:_-]{0,63}',s) for s in scopes):
            raise CommandError('Invalid product/scopes')
        Product.objects.update_or_create(pk=o['slug'],defaults={'name':o['name'],'scopes':scopes})
        audit('product.configured',target=o['slug'])
        self.stdout.write('Product configured')
