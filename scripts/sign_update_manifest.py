"""Sign release metadata using the private GitHub Actions secret."""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'.atlas/build-tools'))
sys.path.insert(0,str(ROOT))
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding
from atlas import __version__
from atlas.update_trust import REPOSITORY,canonical,verify_manifest


def main():
    pem=os.environ.get('ATLAS_OTA_PRIVATE_KEY')
    if not pem:raise SystemExit('Clé OTA absente : publication refusée.')
    key=serialization.load_pem_private_key(pem.encode(),password=None)
    public=json.loads((ROOT/'atlas/update-public-key.json').read_text(encoding='utf-8'))
    if format(key.public_key().public_numbers().n,'x')!=public['n']:raise SystemExit('Clé OTA incompatible avec les clients.')
    installer=ROOT/'dist'/f'Atlas-Setup-{__version__}-x64.exe'
    payload={'schema':1,'version':__version__,'filename':installer.name,'size':installer.stat().st_size,'sha256':hashlib.sha256(installer.read_bytes()).hexdigest(),'url':f'https://github.com/{REPOSITORY}/releases/download/v{__version__}/{installer.name}'}
    document={'key_id':public['key_id'],'payload':payload,'signature':base64.b64encode(key.sign(canonical(payload),padding.PKCS1v15(),hashes.SHA256())).decode('ascii')}
    verify_manifest(document)
    (ROOT/'dist/atlas-update.json').write_text(json.dumps(document,indent=2)+'\n',encoding='utf-8')
    print('Manifeste OTA signé : atlas-update.json')


if __name__=='__main__':main()
