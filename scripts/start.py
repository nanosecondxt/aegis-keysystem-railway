import os
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from config.hosting import deployment_environment
os.environ.setdefault('APP_ENV',deployment_environment())
if os.environ['APP_ENV'] != 'development':
    from config.deployment import runtime_database_url
    # exec replaces this process/environment. Gunicorn receives the restricted URL, never the owner URL.
    os.environ['DATABASE_URL']=runtime_database_url()
workers = int(os.getenv('WEB_WORKERS', '1' if os.getenv('RAILWAY_SERVICE_ID') else '2'))
threads = int(os.getenv('WEB_THREADS', '2' if os.getenv('RAILWAY_SERVICE_ID') else '4'))
if not 1 <= workers <= 16 or not 1 <= threads <= 32:
    raise ValueError('Invalid WEB_WORKERS or WEB_THREADS')
os.execvp('gunicorn',['gunicorn','config.wsgi:application','--bind','0.0.0.0:'+os.getenv('PORT','10000'),
                      '--workers',str(workers),'--threads',str(threads),'--worker-class','gthread','--timeout','45',
                      '--max-requests','2000','--max-requests-jitter','200','--error-logfile','-',
                      '--log-level','warning','--forwarded-allow-ips','',
                      '--limit-request-line','4094','--limit-request-fields','50','--limit-request-field_size','4096'])
