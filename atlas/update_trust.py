"""Pinned release-manifest verification, independent from Windows Authenticode.

RSA PKCS#1 v1.5 with SHA-256, strict RFC 8017 encoding. Runtime is stdlib-only.
Signing is done by the release builder with pyca/cryptography, never by clients.
"""
import base64
import hashlib
import hmac
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

REPOSITORY='DieumerciMahamba/atlas-mercy-technology'
API_URL=f'https://api.github.com/repos/{REPOSITORY}/releases/latest'
PUBLIC_KEY_PATH=Path(__file__).with_name('update-public-key.json')


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode('ascii')


def version_tuple(version):
    if not isinstance(version,str) or not re.fullmatch(r'\d{1,5}\.\d{1,5}\.\d{1,5}',version):
        raise ValueError('Version de mise à jour invalide.')
    return tuple(map(int,version.split('.')))


def asset_url(url,version,name):
    expected=f'https://github.com/{REPOSITORY}/releases/download/v{version}/{name}'
    if url!=expected:
        raise ValueError('Origine de mise à jour non autorisée.')
    return url


def verify_manifest(document,public_key=None):
    key=public_key or json.loads(PUBLIC_KEY_PATH.read_text(encoding='utf-8'))
    if not isinstance(document,dict) or document.get('key_id')!=key['key_id']:
        raise ValueError('Clé de signature de mise à jour inconnue.')
    payload=document.get('payload')
    signature=base64.b64decode(document.get('signature',''),validate=True)
    modulus=int(key['n'],16); exponent=key['e']; length=(modulus.bit_length()+7)//8
    if modulus.bit_length()<2048 or exponent!=65537 or len(signature)!=length or int.from_bytes(signature,'big')>=modulus:
        raise ValueError('Signature de mise à jour invalide.')
    digest_info=bytes.fromhex('3031300d060960864801650304020105000420')+hashlib.sha256(canonical(payload)).digest()
    expected=b'\x00\x01'+b'\xff'*(length-len(digest_info)-3)+b'\x00'+digest_info
    decoded=pow(int.from_bytes(signature,'big'),exponent,modulus).to_bytes(length,'big')
    if not hmac.compare_digest(decoded,expected):
        raise ValueError('La signature de la mise à jour ne correspond pas au contenu.')
    if not isinstance(payload,dict) or payload.get('schema')!=1:
        raise ValueError('Format de manifeste non pris en charge.')
    version=payload.get('version');version_tuple(version)
    name=f'Atlas-Setup-{version}-x64.exe'
    if payload.get('filename')!=name or type(payload.get('size')) is not int or not 0<payload['size']<=512*1024*1024 or not re.fullmatch(r'[a-f0-9]{64}',payload.get('sha256','')):
        raise ValueError('Métadonnées de mise à jour invalides.')
    asset_url(payload.get('url'),version,name)
    return payload


def verify_installer(path,payload):
    path=Path(path)
    if path.is_symlink() or path.stat().st_size!=payload['size']:
        raise ValueError('Taille du téléchargement incorrecte.')
    digest=hashlib.sha256()
    with path.open('rb') as file:
        for chunk in iter(lambda:file.read(1024*1024),b''):digest.update(chunk)
    if not hmac.compare_digest(digest.hexdigest(),payload['sha256']):
        raise ValueError('Empreinte du téléchargement incorrecte.')
    return True
