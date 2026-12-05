"""Personal-file browsing and bounded, passive previews (local or SMB)."""
from __future__ import annotations

import base64
import heapq
import os
import re
import stat
import secrets
import hashlib
import shutil
from pathlib import Path

from atlas.engine import Policy, is_link, OFFLINE, RECALL,EXCLUDED

TEXT_EXTENSIONS=set('.txt .md .csv .log .json .xml .yaml .yml .ini .cfg .py .js .ts .css .html .php .sql'.split())
IMAGE_TYPES={'.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.gif':'image/gif','.webp':'image/webp'}
OPEN_EXTENSIONS=set('.txt .md .csv .pdf .docx .xlsx .pptx .odt .ods .odp .rtf .png .jpg .jpeg .gif .webp .bmp .heic .mp3 .wav .flac .mp4 .mkv .mov .avi'.split())


def checked_path(value,policy=None,write=False,must_exist=True):
    if not isinstance(value,str) or not value.strip() or '\0' in value or len(value)>32700:
        raise ValueError('Chemin de fichier invalide.')
    value=value.strip()
    if os.name=='nt':
        if value.startswith(('\\\\?','\\\\.')) or ':' in value[2:] or any(x in value for x in '*?"<>|'):
            raise ValueError('Chemin de périphérique ou flux alternatif interdit.')
        if value.startswith('\\\\'):
            parts=value[2:].split('\\')
            if len(parts)<2 or not re.fullmatch(r'[\w.-]+',parts[0]) or not parts[1] or parts[1].endswith('$'):
                raise ValueError('Indiquez un partage SMB : \\\\serveur\\partage, sans partage administratif.')
        elif not re.match(r'^[A-Za-z]:[\\/]',value):
            raise ValueError('Indiquez un chemin absolu de disque ou de partage SMB.')
    elif not os.path.isabs(value):raise ValueError('Un chemin absolu est requis.')
    path=Path(os.path.abspath(value))
    if {p.casefold() for p in path.parts}&EXCLUDED:raise ValueError('Dossier réservé au système ou à Atlas.')
    policy=policy or Policy()
    for item in (path,*path.parents):
        try:info=os.lstat(item)
        except FileNotFoundError:
            if item==path and must_exist:raise
            continue
        if is_link(info):raise ValueError('Les liens, jonctions et points de réanalyse sont exclus.')
        if getattr(info,'st_file_attributes',0)&(OFFLINE|RECALL):raise ValueError('Fichier cloud non disponible localement.')
    if must_exist and not path.exists():raise ValueError('Chemin absent ou inaccessible.')
    reason=policy.excluded_directory(str(path if path.is_dir() else path.parent))
    if write:reason=reason or policy.protected_reason(str(path))
    if reason:raise ValueError(reason)
    return path


def fingerprint(path):
    info=os.stat(path,follow_symlinks=False)
    return stat_fingerprint(info)


def stat_fingerprint(info):
    if is_link(info) or not stat.S_ISREG(info.st_mode) or getattr(info,'st_file_attributes',0)&(4|OFFLINE|RECALL):
        raise ValueError('Fichier spécial, système, lien ou fichier cloud exclu.')
    return {'size':info.st_size,'mtime_ns':info.st_mtime_ns,'ino':str(info.st_ino),'dev':str(info.st_dev)}


class FileManager:
    def __init__(self,policy=None):self.policy=policy or Policy()

    def listing(self,value,offset=0,query=''):
        path=checked_path(value,self.policy)
        if not path.is_dir():raise ValueError('Sélectionnez un dossier.')
        offset=int(offset)
        if offset<0 or len(query)>200:raise ValueError('Pagination ou recherche invalide.')
        counts={'total':0,'excluded':0}
        def entries():
            with os.scandir(path) as iterator:
                for entry in iterator:
                    if query.casefold() not in entry.name.casefold():continue
                    try:
                        info=entry.stat(follow_symlinks=False)
                        directory=stat.S_ISDIR(info.st_mode)
                        if is_link(info) or getattr(info,'st_file_attributes',0)&(4|OFFLINE|RECALL) or entry.name.startswith('.atlas-transfer-') or entry.name.casefold() in EXCLUDED:
                            counts['excluded']+=1;continue
                        reason=self.policy.excluded_directory(entry.path) if directory else self.policy.protected_reason(entry.path)
                        if reason:counts['excluded']+=1;continue
                        counts['total']+=1
                        yield {'path':entry.path,'name':entry.name,'directory':directory,'size':0 if directory else info.st_size,'mtime':info.st_mtime,'hidden':bool(getattr(info,'st_file_attributes',0)&2)}
                    except OSError:counts['excluded']+=1
        items=heapq.nsmallest(offset+101,entries(),key=lambda row:(not row['directory'],row['name'].casefold(),row['name']))
        return {'path':str(path),'parent':str(path.parent) if path.parent!=path else '',**counts,'items':items[offset:offset+100],'offset':offset,'limit':100,'network':str(path).startswith('\\\\')}

    def detail(self,value):
        path=checked_path(value,self.policy)
        info=path.stat()
        result={'path':str(path),'name':path.name,'directory':path.is_dir(),'size':info.st_size,'mtime':info.st_mtime,'preview':'none','content':'','truncated':False,'can_open':path.suffix.lower() in OPEN_EXTENSIONS}
        if path.is_dir():return result
        fingerprint(path)
        if self.policy.protected_reason(str(path)):raise ValueError('Fichier protégé : aperçu désactivé.')
        if path.suffix.lower() in TEXT_EXTENSIONS:
            with path.open('rb') as file:data=file.read(128*1024+1)
            data=data[:128*1024];result['truncated']=info.st_size>128*1024
            if data.startswith((b'\xff\xfe',b'\xfe\xff')):encoding='utf-16'
            else:encoding='utf-8-sig'
            result.update(preview='text',content=data.decode(encoding,errors='replace'))
        elif path.suffix.lower() in IMAGE_TYPES and info.st_size<=5*1024*1024:
            with path.open('rb') as file:data=file.read(5*1024*1024+1)
            if len(data)<=5*1024*1024:result.update(preview='image',content='data:'+IMAGE_TYPES[path.suffix.lower()]+';base64,'+base64.b64encode(data).decode())
        return result

    def open(self,value):
        path=checked_path(value,self.policy)
        if path.is_dir() or path.suffix.lower() not in OPEN_EXTENSIONS or self.policy.protected_reason(str(path)):
            raise ValueError('Ouverture directe réservée aux documents et médias. Le code se lit dans l’aperçu.')
        fingerprint(path)
        if os.name!='nt':raise ValueError('Ouverture avec l’application Windows uniquement.')
        os.startfile(str(path))
        return {'ok':True}

    def receive(self,stream,length,destination,name):
        from atlas.quickshare import safe_name
        name=safe_name(name);folder=checked_path(destination,self.policy,write=True)
        if not folder.is_dir() or length<0 or length>100*1024**3:raise ValueError('Dossier ou taille de dépôt invalide.')
        if length+64*1024**2>shutil.disk_usage(folder).free:raise ValueError('Espace libre insuffisant.')
        temporary=folder/('.atlas-transfer-'+secrets.token_hex(16)+'.partial');digest=hashlib.sha256();remaining=length
        try:
            with temporary.open('xb') as output:
                while remaining:
                    chunk=stream.read(min(1024*1024,remaining))
                    if not chunk:raise ValueError('Dépôt incomplet ; aucune copie publiée.')
                    output.write(chunk);digest.update(chunk);remaining-=len(chunk)
                output.flush();os.fsync(output.fileno())
            checked_path(str(folder),self.policy,write=True);target=folder/name;number=1
            while True:
                try:
                    if os.name=='nt':os.rename(temporary,target)
                    else:os.link(temporary,target);temporary.unlink()
                    break
                except FileExistsError:number+=1;target=folder/(Path(name).stem+f' (copie {number})'+Path(name).suffix)
            return {'ok':True,'path':str(target),'name':target.name,'size':length,'sha256':digest.hexdigest()}
        finally:temporary.unlink(missing_ok=True)
