"""Disk-backed transfer plans, four workers, no overwrites, verified moves."""
from __future__ import annotations

import concurrent.futures
import ctypes
from contextlib import contextmanager
import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import threading
import time
from pathlib import Path

from atlas.engine import Policy,contained,delete_exact
from atlas.filesystem import checked_path,fingerprint,stat_fingerprint

ACTIVE={'preparing','running','paused','cancelling'}


def filesystem_name(path):
    if os.name!='nt':return ''
    buffer=ctypes.create_unicode_buffer(64)
    if ctypes.windll.kernel32.GetVolumeInformationW(Path(path).anchor,None,0,None,None,None,buffer,len(buffer)):return buffer.value.upper()
    return ''


class Transfers:
    def __init__(self,directory,policy=None):
        self.directory=Path(directory);self.policy=policy or Policy();self.lock=threading.RLock()
        self.jobs={};self.events={};self.workers={}
        if self.directory.exists():
            for file in sorted(self.directory.glob('*/status.json'),key=lambda p:p.stat().st_mtime,reverse=True)[:50]:
                try:
                    data=json.loads(file.read_text(encoding='utf-8'))
                    if data['status'] in ACTIVE|{'ready'}:data.update(status='interrupted',message='Session interrompue : vérifiez les copies réalisées puis préparez un nouveau transfert. Les sources non déplacées restent en place.')
                    self.jobs[data['id']]=data
                except (OSError,ValueError,KeyError):pass

    def snapshot(self):
        with self.lock:
            items=[dict(job) for job in self.jobs.values()]
            now=time.time()
            for job in items:job['rate']=job['bytes_done']/max(1,now-job.get('started',now)) if job.get('started') else 0
            return {'active':any(j['status'] in ACTIVE for j in items),'jobs':sorted(items,key=lambda j:j['created'],reverse=True)[:50]}

    def _save(self,job):
        folder=self.directory/job['id'];folder.mkdir(parents=True,exist_ok=True)
        temp=folder/'status.tmp';temp.write_text(json.dumps(job,ensure_ascii=False),encoding='utf-8');os.replace(temp,folder/'status.json')

    def prepare(self,paths,destination,mode='copy',verify=True):
        if mode not in {'copy','move'} or not isinstance(paths,list) or not 1<=len(paths)<=500 or type(verify) is not bool:
            raise ValueError('Choisissez 1 à 500 fichiers ou dossiers et un mode de transfert valide.')
        target=checked_path(destination,self.policy,write=True)
        if not target.is_dir():raise ValueError('La destination doit être un dossier existant.')
        sources=list(dict.fromkeys(str(checked_path(p,self.policy,write=True)) for p in paths))
        sources=[p for p in sources if not any(p!=other and contained(p,other) for other in sources)]
        for source in sources:
            if Path(source).is_dir() and contained(str(target),source):raise ValueError('La destination ne peut pas être à l’intérieur du dossier source.')
            if Path(source).parent==Path(source):raise ValueError('Sélectionnez des dossiers ou fichiers, plutôt que la racine complète du disque.')
        with self.lock:
            if self.snapshot()['active']:raise ValueError('Un transfert est déjà actif.')
            identifier=secrets.token_hex(16);cancel=threading.Event();pause=threading.Event()
            job={'id':identifier,'created':time.time(),'status':'preparing','mode':mode,'verify':verify or mode=='move','destination':str(target),'sources':sources,'files':0,'total':0,'done':0,'bytes_done':0,'errors':0,'skipped':0,'samples':[],'current':'','message':'Préparation du manifeste et contrôle des chemins.','expires':time.time()+1800}
            job['filesystem']=filesystem_name(target)
            self.jobs[identifier]=job;self.events[identifier]=(cancel,pause);self._save(job)
            worker=threading.Thread(target=self._prepare,args=(job,),daemon=True);self.workers[identifier]=worker;worker.start()
        return {'id':identifier,'ok':True}

    @contextmanager
    def _connect(self,job):
        connection=sqlite3.connect(self.directory/job['id']/'manifest.sqlite3');connection.row_factory=sqlite3.Row
        connection.execute('PRAGMA cache_size=-4096')
        try:
            yield connection
            connection.commit()
        finally:connection.close()

    def _failure(self,job,path,error,skipped=False):
        with self.lock:
            job['skipped' if skipped else 'errors']+=1
            if len(job['samples'])<30:job['samples'].append({'path':str(path),'error':str(error)})

    def _prepare(self,job):
        cancel,_=self.events[job['id']]
        try:
            with self._connect(job) as db:
                db.executescript('CREATE TABLE files(path TEXT PRIMARY KEY,target TEXT,size INTEGER,mtime_ns INTEGER,ino TEXT,dev TEXT,status TEXT);CREATE TABLE dirs(path TEXT PRIMARY KEY,target TEXT,scanned INTEGER DEFAULT 0);')
                reserved=set()
                for source in job['sources']:
                    path=Path(source);name=path.name;target=Path(job['destination'])/name;n=1
                    while target.exists() or str(target).casefold() in reserved:
                        n+=1;target=Path(job['destination'])/(path.stem+f' (copie {n})'+path.suffix)
                    reserved.add(str(target).casefold())
                    if path.is_dir():db.execute('INSERT INTO dirs(path,target) VALUES(?,?)',(source,str(target)))
                    else:self._add(db,job,path,target)
                while not cancel.is_set():
                    directory=db.execute('SELECT path,target FROM dirs WHERE scanned=0 LIMIT 1').fetchone()
                    if not directory:break
                    try:
                        source=checked_path(directory['path'],self.policy,write=True)
                        with os.scandir(source) as entries:
                            for entry in entries:
                                if cancel.is_set():break
                                target=Path(directory['target'])/entry.name
                                try:
                                    path=checked_path(entry.path,self.policy,write=True)
                                    if path.is_dir():db.execute('INSERT INTO dirs(path,target) VALUES(?,?)',(str(path),str(target)))
                                    else:self._add(db,job,path,target)
                                except (OSError,ValueError) as exc:self._failure(job,entry.path,exc,True)
                    except (OSError,ValueError) as exc:self._failure(job,directory['path'],exc,True)
                    db.execute('UPDATE dirs SET scanned=1 WHERE path=?',(directory['path'],));db.commit()
                free=shutil.disk_usage(job['destination']).free
                if job['total']>free:raise ValueError('Espace libre insuffisant dans la destination.')
            with self.lock:job.update(status='cancelled' if cancel.is_set() else 'ready',message='Aucun fichier existant ne sera écrasé. Confirmez le transfert après vérification du périmètre.');self._save(job)
        except Exception as exc:
            with self.lock:job.update(status='error',message=str(exc));self._save(job)

    def _add(self,db,job,path,target):
        data=fingerprint(path)
        if job.get('filesystem') in {'FAT','FAT32'} and data['size']>=(2**31 if job['filesystem']=='FAT' else 2**32):raise ValueError('Fichier trop volumineux pour le format FAT/FAT32 de destination ; source conservée.')
        if job['mode']=='move' and os.stat(path).st_nlink>1:raise ValueError('Déplacement de liens physiques exclu.')
        db.execute('INSERT INTO files VALUES(?,?,?,?,?,?,?)',(str(path),str(target),data['size'],data['mtime_ns'],data['ino'],data['dev'],'pending'))
        with self.lock:job['files']+=1;job['total']+=data['size'];job['current']=str(path)

    def launch(self,identifier,word):
        with self.lock:
            job=self.jobs.get(identifier)
            if not job or job['status']!='ready' or job['expires']<time.time() or word!=('DEPLACER' if job['mode']=='move' else 'COPIER'):
                raise ValueError('Préparez un nouvel aperçu et saisissez le mot de confirmation.')
            if self.snapshot()['active']:raise ValueError('Un transfert est déjà actif.')
            checked_path(job['destination'],self.policy,write=True)
            if job['total']>shutil.disk_usage(job['destination']).free:raise ValueError('Espace libre insuffisant.')
            job.update(status='running',started=time.time(),message='Transfert en cours.');self._save(job)
            worker=threading.Thread(target=self._run,args=(job,),daemon=True);self.workers[identifier]=worker;worker.start()
        return {'ok':True}

    def control(self,identifier,action):
        with self.lock:
            job=self.jobs.get(identifier)
            if not job or identifier not in self.events:raise ValueError('Transfert de cette session introuvable.')
            cancel,pause=self.events[identifier]
            if action=='cancel' and job['status'] in ACTIVE|{'ready'}:
                cancel.set();pause.clear();job['status']='cancelling' if job['status'] in ACTIVE else 'cancelled'
            elif action=='pause' and job['status']=='running':pause.set();job['status']='paused'
            elif action=='resume' and job['status']=='paused':pause.clear();job['status']='running'
            else:raise ValueError('Commande incompatible avec l’état du transfert.')
            self._save(job)
        return {'ok':True}

    def _gate(self,job):
        cancel,pause=self.events[job['id']]
        while pause.is_set() and not cancel.is_set():cancel.wait(.1)
        if cancel.is_set():raise InterruptedError('Transfert arrêté ; les copies déjà terminées sont conservées.')

    def _copy(self,job,row):
        temporary=None
        try:
            self._gate(job)
            source=checked_path(row['path'],self.policy,write=True)
            if fingerprint(source)!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Le fichier source a changé depuis l’aperçu.')
            target=checked_path(row['target'],self.policy,write=True,must_exist=False)
            if target.exists():raise ValueError('La destination existe déjà : fichier conservé sans écrasement.')
            target.parent.mkdir(parents=True,exist_ok=True)
            checked_path(str(target.parent),self.policy,write=True)
            temporary=target.with_name('.atlas-transfer-'+secrets.token_hex(12)+'.partial')
            digest=hashlib.sha256()
            written=0
            with source.open('rb') as input_file,temporary.open('xb') as output:
                if stat_fingerprint(os.fstat(input_file.fileno()))!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Le fichier ouvert ne correspond plus à la source sélectionnée.')
                if fingerprint(source)!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Source modifiée à l’ouverture.')
                while chunk:=input_file.read(4*1024*1024):
                    self._gate(job);written+=len(chunk)
                    if written>row['size']:raise ValueError('La source a grandi pendant le transfert.')
                    output.write(chunk)
                    if job['verify']:digest.update(chunk)
                    with self.lock:job['bytes_done']+=len(chunk);job['current']=str(source)
                output.flush();os.fsync(output.fileno())
                if stat_fingerprint(os.fstat(input_file.fileno()))!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Le fichier source a changé pendant la lecture.')
            if fingerprint(source)!={k:row[k] for k in ('size','mtime_ns','ino','dev')}:raise ValueError('Source modifiée pendant la copie ; source conservée.')
            if temporary.stat().st_size!=row['size']:raise ValueError('Taille de copie incorrecte.')
            if job['verify']:
                check=hashlib.sha256()
                with temporary.open('rb') as file:
                    while chunk:=file.read(4*1024*1024):self._gate(job);check.update(chunk)
                if check.digest()!=digest.digest():raise ValueError('Vérification SHA-256 incorrecte ; source conservée.')
            shutil.copystat(source,temporary,follow_symlinks=False);self._gate(job)
            checked_path(str(target.parent),self.policy,write=True)
            if os.name=='nt':os.rename(temporary,target)
            else:os.link(temporary,target);temporary.unlink()
            temporary=None
            if job['mode']=='move':
                self._gate(job);checked_path(str(source),self.policy,write=True);delete_exact(dict(row))
            with self.lock:job['done']+=1
            return row['path'],'done'
        except InterruptedError:return row['path'],'cancelled'
        except Exception as exc:self._failure(job,row['path'],exc);return row['path'],'error'
        finally:
            if temporary is not None:
                try:temporary.unlink(missing_ok=True)
                except OSError:pass

    def _run(self,job):
        try:
            with self._connect(job) as db,concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                for row in db.execute('SELECT * FROM dirs ORDER BY length(target)'):
                    self._gate(job);target=checked_path(row['target'],self.policy,write=True,must_exist=False);target.mkdir(parents=True,exist_ok=True)
                cursor=db.execute("SELECT * FROM files WHERE status='pending'");futures=set()
                while True:
                    self._gate(job)
                    while len(futures)<4:
                        row=cursor.fetchone()
                        if row is None:break
                        futures.add(pool.submit(self._copy,job,dict(row)))
                    if not futures:break
                    finished,futures=concurrent.futures.wait(futures,return_when=concurrent.futures.FIRST_COMPLETED)
                    for future in finished:
                        path,status=future.result();db.execute('UPDATE files SET status=? WHERE path=?',(status,path))
                    db.commit()
                    with self.lock:self._save(job)
                if job['mode']=='move':
                    for row in db.execute('SELECT path FROM dirs ORDER BY length(path) DESC'):
                        try:checked_path(row['path'],self.policy,write=True).rmdir()
                        except OSError:pass
            with self.lock:job.update(status='review' if job['errors'] or job['skipped'] else 'complete',finished=time.time(),message='Opération terminée. Les fichiers ignorés ou en erreur restent à examiner.');self._save(job)
        except InterruptedError:
            with self.lock:job.update(status='cancelled',finished=time.time(),message='Transfert arrêté. Copies terminées conservées, sources restantes conservées.');self._save(job)
        except Exception as exc:
            with self.lock:job.update(status='error',finished=time.time(),message=str(exc));self._save(job)
