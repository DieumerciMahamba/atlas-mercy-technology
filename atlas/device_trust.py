"""Windows-user-bound device credentials and stable LAN identity (DPAPI)."""
import ctypes
import json
import os
import secrets
import time
from pathlib import Path


def dpapi(data,decrypt=False):
    if os.name!='nt':raise ValueError('Association permanente disponible sur Windows uniquement.')
    from ctypes import wintypes
    class Blob(ctypes.Structure):_fields_=[('size',wintypes.DWORD),('data',ctypes.POINTER(ctypes.c_ubyte))]
    buffer=ctypes.create_string_buffer(data);source=Blob(len(data),ctypes.cast(buffer,ctypes.POINTER(ctypes.c_ubyte)));target=Blob()
    api=ctypes.WinDLL('crypt32',use_last_error=True);kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.LocalFree.argtypes=[ctypes.c_void_p];kernel.LocalFree.restype=ctypes.c_void_p
    if decrypt:
        api.CryptUnprotectData.argtypes=[ctypes.POINTER(Blob),ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
        result=api.CryptUnprotectData(ctypes.byref(source),None,None,None,None,1,ctypes.byref(target))
    else:
        api.CryptProtectData.argtypes=[ctypes.POINTER(Blob),wintypes.LPCWSTR,ctypes.c_void_p,ctypes.c_void_p,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(Blob)]
        result=api.CryptProtectData(ctypes.byref(source),'Atlas approved devices',None,None,None,1,ctypes.byref(target))
    if not result:raise ctypes.WinError(ctypes.get_last_error())
    try:return ctypes.string_at(target.data,target.size)
    finally:kernel.LocalFree(target.data)


class DeviceTrust:
    def __init__(self,folder):
        self.file=Path(folder)/'approved-devices.dpapi';self.data={'devices':{},'identity':{}}
        self.error=''
        if self.file.exists():
            try:self.data=json.loads(dpapi(self.file.read_bytes(),True))
            except (OSError,ValueError,KeyError):self.error='Les associations chiffrées sont illisibles avec ce compte Windows. Réassociez les appareils après sauvegarde du dossier local.'

    def save(self):
        self.file.parent.mkdir(parents=True,exist_ok=True);temp=self.file.with_suffix('.tmp');temp.write_bytes(dpapi(json.dumps(self.data).encode()));os.replace(temp,self.file)

    def enroll(self,name):
        if len(self.data['devices'])>=32:raise ValueError('32 appareils mémorisés au maximum. Révoquez un appareil ancien.')
        identifier=secrets.token_hex(16);secret=secrets.token_urlsafe(32)
        self.data['devices'][identifier]={'id':identifier,'name':name,'secret':secret,'created':time.time(),'last_seen':time.time()};self.save()
        return {'id':identifier,'secret':secret}

    def authenticate(self,identifier,secret):
        if not isinstance(identifier,str) or len(identifier)!=32:raise ValueError('Appareil non reconnu.')
        item=self.data['devices'].get(identifier)
        if not item or not isinstance(secret,str) or not secrets.compare_digest(secret,item['secret']):raise ValueError('Appareil non reconnu ou accès révoqué.')
        item['last_seen']=time.time();self.save();return item

    def revoke(self,identifier):
        if not isinstance(identifier,str):raise ValueError('Identifiant invalide.')
        if identifier not in self.data['devices']:raise ValueError('Appareil introuvable.')
        self.data['devices'].pop(identifier);self.save()

    def snapshot(self):return [{k:item[k] for k in ('id','name','created','last_seen')} for item in self.data['devices'].values()]
