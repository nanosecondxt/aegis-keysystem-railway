import uuid
from django.conf import settings
from django.contrib.auth.models import AbstractUser
from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower
from django_otp.models import Device as OTPDevice, ThrottlingMixin
from django_otp.oath import TOTP


class Product(models.Model):
    slug = models.SlugField(primary_key=True, max_length=48)
    name = models.CharField(max_length=100)
    scopes = models.JSONField(default=list)
    description = models.CharField(max_length=240,blank=True)
    def __str__(self): return self.name


class AdminUser(AbstractUser):
    email = models.EmailField(unique=True)
    role = models.CharField(max_length=16, choices=[(r, r) for r in ('owner', 'administrator', 'support')])
    products = models.ManyToManyField(Product, blank=True)
    auth_epoch = models.PositiveIntegerField(default=0)
    invite_hash = models.CharField(max_length=256, blank=True)
    invite_expires = models.DateTimeField(null=True, blank=True)
    class Meta:
        constraints = [models.UniqueConstraint(Lower('email'), name='unique_email_casefold'),
                       models.UniqueConstraint(Lower('username'), name='unique_username_casefold'),
                       models.CheckConstraint(condition=Q(role__in=['owner','administrator','support']), name='valid_admin_role')]


class MFADevice(ThrottlingMixin, OTPDevice):
    encrypted_secret = models.TextField()
    last_t = models.BigIntegerField(default=-1)
    def get_throttle_factor(self): return 2
    def verify_token(self, token):
        from .security import decrypt
        allowed, _ = self.verify_is_allowed()
        if not allowed: return False
        try: numeric = int(token)
        except (ValueError, TypeError): numeric = -1
        otp = TOTP(bytes.fromhex(decrypt(self.encrypted_secret)), step=30, digits=6)
        if len(str(token)) == 6 and otp.verify(numeric, tolerance=1, min_t=self.last_t + 1):
            self.last_t = otp.t()
            self.throttle_reset(commit=False)
            self.save()
            return True
        self.throttle_increment()
        return False


class RecoveryCode(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    digest = models.CharField(max_length=256)


class SetupGate(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    admin_seeded = models.BooleanField(default=False)


class AdminAccessKey(models.Model):
    id=models.UUIDField(primary_key=True,default=uuid.uuid4,editable=False)
    user=models.ForeignKey(settings.AUTH_USER_MODEL,on_delete=models.CASCADE,related_name='access_keys')
    digest=models.CharField(max_length=64,unique=True,null=True)
    encoded_hash=models.CharField(max_length=256)
    masked=models.CharField(max_length=20)
    created_at=models.DateTimeField(auto_now_add=True)
    revoked_at=models.DateTimeField(null=True,blank=True)


class Policy(models.Model):
    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    max_duration_days = models.PositiveIntegerField(default=3650)
    max_devices = models.PositiveIntegerField(default=10)
    max_sessions = models.PositiveIntegerField(default=10)
    max_resets = models.PositiveIntegerField(default=3)
    reset_cooldown_hours = models.PositiveIntegerField(default=168)


class License(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    digest = models.CharField(max_length=64, unique=True)
    uniqueness_digest = models.CharField(max_length=64, unique=True)
    digest_kid = models.CharField(max_length=32)
    masked = models.CharField(max_length=16)
    product = models.ForeignKey(Product, on_delete=models.PROTECT)
    projects = models.ManyToManyField(Product,related_name='project_licenses',blank=True)
    status = models.CharField(max_length=12, default='active', choices=[(s, s) for s in ('active', 'suspended', 'revoked')])
    customer_ref = models.CharField(max_length=120, blank=True)
    notes = models.TextField(blank=True, max_length=2000)
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)
    duration_days = models.PositiveIntegerField(null=True, blank=True)
    first_activated_at = models.DateTimeField(null=True, blank=True)
    max_devices = models.PositiveIntegerField(default=1)
    max_sessions = models.PositiveIntegerField(default=1)
    reset_count = models.PositiveIntegerField(default=0)
    last_reset_at = models.DateTimeField(null=True, blank=True)
    network_override_until = models.DateTimeField(null=True, blank=True)
    class Meta:
        constraints = [models.CheckConstraint(condition=Q(max_devices__gte=1) & Q(max_sessions__gte=1), name='positive_license_limits'),
                       models.CheckConstraint(condition=Q(duration_days__isnull=True) | Q(duration_days__gte=1), name='positive_duration'),
                       models.CheckConstraint(condition=Q(status__in=['active','suspended','revoked']), name='valid_license_status'),
                       models.UniqueConstraint(fields=['customer_ref'],condition=~Q(customer_ref='') & ~Q(status='revoked'),name='one_current_key_per_customer')]


class Device(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    license = models.ForeignKey(License, on_delete=models.CASCADE, related_name='devices')
    thumbprint = models.CharField(max_length=64)
    public_key = models.JSONField()
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['license', 'thumbprint'], name='unique_license_device')]


class ClientSession(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    license = models.ForeignKey(License, on_delete=models.CASCADE)
    device = models.ForeignKey(Device, on_delete=models.CASCADE)
    project = models.ForeignKey(Product,on_delete=models.PROTECT,null=True)
    created_at = models.DateTimeField(auto_now_add=True)
    absolute_expires_at = models.DateTimeField()
    expires_at = models.DateTimeField()
    revoked_at = models.DateTimeField(null=True, blank=True)


class RefreshCredential(models.Model):
    digest = models.CharField(max_length=64, primary_key=True)
    session = models.ForeignKey(ClientSession, on_delete=models.CASCADE)
    used_at = models.DateTimeField(null=True, blank=True)


class Challenge(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    license = models.ForeignKey(License, on_delete=models.CASCADE)
    action = models.CharField(max_length=16)
    payload_hash = models.CharField(max_length=64)
    public_key = models.JSONField()
    message = models.TextField()
    expires_at = models.DateTimeField()
    consumed_at = models.DateTimeField(null=True, blank=True)


class Idempotency(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    key = models.UUIDField()
    fingerprint = models.CharField(max_length=64)
    result = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
    class Meta:
        constraints = [models.UniqueConstraint(fields=['actor', 'key'], name='unique_admin_idempotency')]


class AuditEvent(models.Model):
    at = models.DateTimeField(auto_now_add=True, db_index=True)
    event = models.CharField(max_length=64, db_index=True)
    actor = models.CharField(max_length=64, blank=True)
    target = models.CharField(max_length=64, blank=True)
    ip_tag = models.CharField(max_length=64, blank=True)
    data = models.JSONField(default=dict)


class RateBucket(models.Model):
    key = models.CharField(max_length=200, primary_key=True)
    count = models.BigIntegerField(default=0)
    expires_at = models.DateTimeField(db_index=True)
