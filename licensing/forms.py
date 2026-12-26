from django import forms
from .models import License, Policy, Product


class AdminKeyForm(forms.Form):
    access_key=forms.RegexField(r'^[0-9]{32}$',min_length=32,max_length=32,label='Admin access key',
        strip=False,widget=forms.PasswordInput(attrs={'autocomplete':'off','inputmode':'numeric','placeholder':'Your 32-digit administrator key'}))


class ProjectForm(forms.ModelForm):
    scope_list=forms.CharField(initial='resource:read',label='Scopes',help_text='Comma-separated permissions.')
    class Meta:
        model=Product
        fields=['slug','name','description']
        labels={'slug':'Project ID','name':'Project name'}
    def clean_slug(self):
        import re
        value=self.cleaned_data['slug']
        if not re.fullmatch(r'[a-z0-9_-]{1,48}',value):raise forms.ValidationError('Use lowercase letters, numbers, underscores or hyphens.')
        return value
    def clean_scope_list(self):
        import re
        values=list(dict.fromkeys(s.strip() for s in self.cleaned_data['scope_list'].split(',')))
        if not 1<=len(values)<=20 or any(not re.fullmatch(r'[a-z][a-z0-9:_-]{0,63}',s) for s in values):raise forms.ValidationError('Invalid permission scopes.')
        return values


class CreateLicenseForm(forms.Form):
    product = forms.ModelChoiceField(queryset=Product.objects.none(),required=False,label='Primary project (API compatibility)')
    projects=forms.ModelMultipleChoiceField(queryset=Product.objects.none(),required=False,widget=forms.CheckboxSelectMultiple,label='Projects this key unlocks')
    customer_ref = forms.CharField(max_length=120, required=False)
    notes = forms.CharField(max_length=2000, required=False, widget=forms.Textarea)
    duration_days = forms.IntegerField(min_value=1, required=False, initial=30, label='Days from first activation')
    expires_at = forms.DateTimeField(required=False, widget=forms.DateTimeInput(attrs={'type': 'datetime-local'}), label='Absolute expiration (UTC)')
    max_devices = forms.IntegerField(min_value=1, initial=1)
    max_sessions = forms.IntegerField(min_value=1, initial=3)
    count = forms.IntegerField(min_value=1, max_value=100, initial=1)
    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['product'].queryset = Product.objects.all() if user.role == 'owner' else user.products.all()
        self.fields['projects'].queryset=self.fields['product'].queryset
    def clean(self):
        data = super().clean()
        policy, _ = Policy.objects.get_or_create(pk=1)
        projects=list(data.get('projects',[]))
        if data.get('product') and data['product'] not in projects:projects.insert(0,data['product'])
        if not projects:raise forms.ValidationError('Choose at least one project.')
        data['projects']=projects
        data['product']=data.get('product') or projects[0]
        if not data.get('duration_days') and not data.get('expires_at'):
            raise forms.ValidationError('Set a duration or absolute expiration.')
        from django.utils import timezone
        from datetime import timedelta
        if data.get('expires_at') and not timezone.now() < data['expires_at'] <= timezone.now()+timedelta(days=policy.max_duration_days):
            self.add_error('expires_at', 'Expiration is outside policy limits.')
        for key, maximum in [('duration_days', policy.max_duration_days), ('max_devices', policy.max_devices), ('max_sessions', policy.max_sessions)]:
            if data.get(key, 0) and data[key] > maximum: self.add_error(key, 'Exceeds policy limit.')
        return data


class MutationForm(forms.Form):
    action = forms.ChoiceField(choices=[(s,s) for s in ('notes','suspend','resume','revoke','renew','reset','revoke_sessions','network_override','limits','projects')])
    projects=forms.ModelMultipleChoiceField(queryset=Product.objects.all(),required=False,widget=forms.CheckboxSelectMultiple)
    notes = forms.CharField(max_length=2000, required=False, widget=forms.Textarea)
    customer_ref = forms.CharField(max_length=120, required=False)
    expires_at = forms.DateTimeField(required=False, widget=forms.DateTimeInput(attrs={'type': 'datetime-local'}))
    device_id = forms.UUIDField(required=False, label='Device UUID (blank resets all devices)')
    session_id = forms.UUIDField(required=False, label='Session UUID (blank revokes all sessions)')
    reason = forms.ChoiceField(choices=[(r,r) for r in ('customer_request','suspected_abuse','lost_device','billing','maintenance','security_incident','correction')])
    override_hours = forms.IntegerField(min_value=1, max_value=168, required=False)
    max_devices = forms.IntegerField(min_value=1, required=False)
    max_sessions = forms.IntegerField(min_value=1, required=False)
    def clean(self):
        data = super().clean()
        action = data.get('action')
        required = {'renew': ['expires_at'], 'network_override': ['override_hours'], 'limits': ['max_devices','max_sessions'], 'projects':['projects']}
        for field in required.get(action, []):
            if not data.get(field): self.add_error(field, 'Required for this action.')
        return data


class PolicyForm(forms.ModelForm):
    class Meta:
        model = Policy
        fields = ['max_duration_days','max_devices','max_sessions','max_resets','reset_cooldown_hours']
    def clean(self):
        data = super().clean()
        for key in ('max_duration_days','max_devices','max_sessions'):
            if data.get(key) == 0: self.add_error(key, 'Must be positive.')
        return data


class StaffForm(forms.Form):
    username = forms.RegexField(r'^[a-zA-Z0-9_.-]{1,64}$')
    email = forms.EmailField(max_length=254)
    role = forms.ChoiceField(choices=[(r,r) for r in ('owner','administrator','support')])
    products = forms.ModelMultipleChoiceField(queryset=Product.objects.all(), required=False)
    def clean_email(self): return self.cleaned_data['email'].lower()


class StaffChangeForm(forms.Form):
    user_id = forms.IntegerField(min_value=1)
    action = forms.ChoiceField(choices=[(a,a) for a in ('disable','role','revoke_sessions','rotate_key')])
    role = forms.ChoiceField(choices=[(r,r) for r in ('owner','administrator','support')], required=False)
    products = forms.ModelMultipleChoiceField(queryset=Product.objects.all(), required=False)
    def clean(self):
        data = super().clean()
        if data.get('action') == 'role' and not data.get('role'): self.add_error('role','Required.')
        return data
