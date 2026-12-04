"""One-time OTA manifest key creation. Private key never enters the repository.

python scripts/create_update_key.py --configure-github
Stores a DPAPI-encrypted local backup and an encrypted GitHub Actions secret.
"""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import subprocess
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT=Path(__file__).resolve().parent.parent


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--configure-github',action='store_true');args=parser.parse_args()
    output=ROOT/'atlas/update-public-key.json'
    if output.exists():raise SystemExit('Clé publique déjà présente. Rotation explicite requise pour ne pas casser les clients existants.')
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    numbers=key.public_key().public_numbers()
    key_id=hashlib.sha256(numbers.n.to_bytes(384,'big')).hexdigest()[:20]
    if os.name!='nt':raise SystemExit('Exécutez la création initiale sur Windows pour la sauvegarde DPAPI.')
    class Blob(ctypes.Structure):_fields_=[('size',ctypes.c_uint32),('data',ctypes.POINTER(ctypes.c_ubyte))]
    buf=ctypes.create_string_buffer(pem);source=Blob(len(pem),ctypes.cast(buf,ctypes.POINTER(ctypes.c_ubyte)));encrypted=Blob()
    if not ctypes.windll.crypt32.CryptProtectData(ctypes.byref(source),'Atlas OTA signing key',None,None,None,0,ctypes.byref(encrypted)):
        raise ctypes.WinError()
    backup=ROOT/'.atlas/ota-signing';backup.mkdir(parents=True,exist_ok=True)
    try:(backup/'manifest-key.dpapi').write_bytes(ctypes.string_at(encrypted.data,encrypted.size))
    finally:ctypes.windll.kernel32.LocalFree(encrypted.data)
    if args.configure_github:
        subprocess.run(['gh','secret','set','ATLAS_OTA_PRIVATE_KEY','--repo','DieumerciMahamba/atlas-mercy-technology'],input=pem,check=True)
    else:raise SystemExit('Utilisez --configure-github pour conserver la clé de publication dans les secrets GitHub.')
    output.write_text(json.dumps({'algorithm':'RS256','key_id':key_id,'e':numbers.e,'n':format(numbers.n,'x')},indent=2)+'\n',encoding='utf-8')
    print(json.dumps({'key_id':key_id,'public_key':str(output),'private_backup':'DPAPI, compte Windows actuel','github_secret':'ATLAS_OTA_PRIVATE_KEY'}))


if __name__=='__main__':main()
