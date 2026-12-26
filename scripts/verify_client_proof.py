"""Accept only public test material from client_tests --interop; verify CNG/server encoding interop."""
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from licensing.security import verify_signature
data=json.loads(sys.stdin.read(4096))
if data['message']!='cross-language-proof-v1':raise ValueError('wrong test message')
verify_signature(data['public_key'],data['message'],data['signature'])
print('CNG signature verified by server implementation')
