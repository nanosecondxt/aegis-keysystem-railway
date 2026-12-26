"use strict";
const toast = (message) => {const el=document.getElementById('toast');if(!el)return;el.textContent=message;el.hidden=false;setTimeout(()=>{el.hidden=true;},2400);};
document.querySelectorAll('[data-copy-target]').forEach(button=>button.addEventListener('click',async()=>{const target=document.getElementById(button.dataset.copyTarget);if(!target)return;try{await navigator.clipboard.writeText(target.textContent);toast('Copied to clipboard');}catch{const selection=window.getSelection();const range=document.createRange();range.selectNodeContents(target);selection.removeAllRanges();selection.addRange(range);toast('Select and copy the highlighted text');}}));
document.querySelectorAll('[data-toggle-key]').forEach(button=>button.addEventListener('click',()=>{const input=document.getElementById(button.dataset.toggleKey);input.type=input.type==='password'?'text':'password';}));
document.querySelectorAll('form[data-confirm]').forEach(form=>form.addEventListener('submit',event=>{if(!window.confirm(form.dataset.confirm))event.preventDefault();}));
const menu=document.querySelector('[data-menu]');const sidebar=document.getElementById('sidebar');
const closeMenu=()=>{sidebar?.classList.remove('open');menu?.setAttribute('aria-expanded','false');};
menu?.addEventListener('click',()=>{const open=sidebar.classList.toggle('open');menu.setAttribute('aria-expanded',String(open));});
document.addEventListener('click',event=>{if(sidebar?.classList.contains('open')&&!sidebar.contains(event.target)&&!menu?.contains(event.target))closeMenu();});
document.addEventListener('keydown',event=>{if(event.key==='Escape')closeMenu();});
const actionForm=document.getElementById('license-action-form');
if(actionForm){const action=actionForm.querySelector('[name="action"]');const groups={notes:['notes','customer_ref'],renew:['expires_at'],reset:['device_id'],revoke_sessions:['session_id'],network_override:['override_hours'],limits:['max_devices','max_sessions'],projects:['projects']};const update=()=>{const allowed=['action','reason',...(groups[action.value]||[])];actionForm.querySelectorAll('[data-action-field]').forEach(group=>{const active=allowed.includes(group.dataset.actionField);group.hidden=!active;group.querySelectorAll('input,select,textarea').forEach(input=>input.disabled=!active);});};action.addEventListener('change',update);update();}

