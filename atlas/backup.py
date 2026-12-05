"""Versioned encrypted backups and conflict-preserving one-way synchronization."""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path,PurePosixPath

from atlas.device_trust import dpapi
from atlas.engine import Policy,contained,is_link,OFFLINE,RECALL
from atlas.filesystem import checked_path,fingerprint,stat_fingerprint

ACTIVE={'inventory','backup','sync','restore','verify','cancelling'}
MAGIC=b'ATLAS4GCM\0'


def json_write(path,data):
    temporary=path.with_name(path.name+'.'+secrets.token_hex(8)+'.tmp')
    try:
        temporary.write_text(json.dumps(data,ensure_ascii=False,indent=2),encoding='utf-8')
        for attempt in range(6):
            try:os.replace(temporary,path);break
            except PermissionError:
                if attempt==5:raise
                time.sleep(.02*(attempt+1))
    finally:temporary.unlink(missing_ok=True)


def b64(data):return base64.b64encode(data).decode('ascii')
def unb64(data):return base64.b64decode(data,validate=True)


def encrypt_value(key,data):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce=os.urandom(12);return nonce+AESGCM(key).encrypt(nonce,data,b'Atlas vault metadata v1')


def decrypt_value(key,data):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key).decrypt(data[:12],data[12:],b'Atlas vault metadata v1')


def password_key(password,salt):
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    if not isinstance(password,str) or not 12<=len(password)<=1024:raise ValueError('La phrase secrète doit contenir entre 12 et 1024 caractères. Conservez-la pour restaurer vos sauvegardes.')
    return Scrypt(salt=salt,length=32,n=32768,r=8,p=1).derive(password.encode('utf-8'))


def object_id(key,digest):
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives import hashes
    address_key=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'Atlas private object addressing v1').derive(key)
    return hmac.new(address_key,digest,hashlib.sha256).hexdigest()


@contextmanager
def database(path):
    connection=sqlite3.connect(path,timeout=20);connection.row_factory=sqlite3.Row
    connection.execute('PRAGMA cache_size=-4096');connection.execute('PRAGMA journal_mode=DELETE')
    connection.execute('PRAGMA trusted_schema=OFF')
    try:
        yield connection;connection.commit()
    finally:connection.close()


class Backups:
    def __init__(self,directory,can_run=lambda:True,operation_lock=None,policy=None):
        self.directory=Path(directory);self.policy=policy or Policy();self.lock=threading.RLock();self.operation_lock=operation_lock or threading.RLock();self.can_run=can_run
        self.plans={};self.keys={};self.previews={};self.state={'status':'idle','files':0,'done':0,'bytes':0,'copied':0,'current':'','errors':0,'excluded':0,'conflicts':0,'samples':[],'message':'Prêt à protéger vos dossiers.'}
        self.stop=threading.Event();self.cancel=threading.Event();self.worker=None;self.scheduler=None;self.paused=False
        self.config=self.directory/'plans.json'
        try:
            saved=json.loads(self.config.read_text(encoding='utf-8'))
            self.plans={p['id']:p for p in saved['plans']}
        except (OSError,ValueError,KeyError):pass
        try:
            for identifier,value in json.loads(dpapi((self.directory/'keys.dpapi').read_bytes(),True)).items():self.keys[identifier]=unb64(value)
        except (OSError,ValueError):pass

    def _save(self):
        with self.lock:
            self.directory.mkdir(parents=True,exist_ok=True);json_write(self.config,{'plans':list(self.plans.values())})

    def _save_keys(self):
        remembered={p['id']:b64(self.keys[p['id']]) for p in self.plans.values() if p.get('remember_key') and p['id'] in self.keys}
        self.directory.mkdir(parents=True,exist_ok=True);target=self.directory/'keys.dpapi';temporary=target.with_suffix('.tmp');temporary.write_bytes(dpapi(json.dumps(remembered).encode()));os.replace(temporary,target)

    def snapshot(self):
        with self.lock:
            plans=[{**p,'unlocked':p['mode']=='sync' or p['id'] in self.keys} for p in self.plans.values()]
            return {'plans':plans,'operation':dict(self.state),'active':self.state['status'] in ACTIVE,'paused':self.paused,'scheduler_running':bool(self.scheduler and self.scheduler.is_alive())}

    def configure(self,data):
        if self.snapshot()['active']:raise ValueError('Attendez la fin de la tâche de sauvegarde.')
        if not isinstance(data,dict) or data.get('mode') not in {'backup','sync'}:raise ValueError('Mode de protection invalide.')
        source=checked_path(data.get('source'),self.policy)
        target=checked_path(data.get('target'),self.policy,write=True)
        if not source.is_dir() or not target.is_dir() or contained(str(target),str(source)) or contained(str(source),str(target)):
            raise ValueError('Choisissez deux dossiers existants séparés, sans inclusion de l’un dans l’autre.')
        label=data.get('name','')
        if not isinstance(label,str) or not 1<=len(label.strip())<=100:raise ValueError('Nommez votre plan de protection.')
        interval=data.get('interval',60)
        if type(interval) is not int or interval not in {0,5,15,30,60,360,1440}:raise ValueError('Fréquence de sauvegarde invalide.')
        exclusions=data.get('exclude',[])
        if not isinstance(exclusions,list) or len(exclusions)>50 or any(not isinstance(x,str) or not 1<=len(x)<=200 for x in exclusions):raise ValueError('Motifs d’exclusion invalides.')
        mode=data['mode'];identifier=secrets.token_hex(16)
        plan={'id':identifier,'name':label.strip(),'source':str(source),'target':str(target),'mode':mode,'interval':interval,'enabled':False,'exclude':exclusions,'remember_key':data.get('remember_key') is True,'created':time.time(),'last_run':None,'next_run':None,'last_status':'never','last_message':''}
        if mode=='backup':
            salt=os.urandom(16);key=os.urandom(32);wrapped=encrypt_value(password_key(data.get('password'),salt),key)
            vault=target/('Atlas-Vault-'+identifier[:8]);vault.mkdir(exist_ok=False)
            json_write(vault/'atlas-vault.json',{'schema':1,'id':identifier,'kdf':'scrypt-32768-8-1','salt':b64(salt),'wrapped_key':b64(wrapped)})
            (vault/'objects').mkdir();plan['vault']=str(vault);self.keys[identifier]=key
            with database(vault/'catalog.sqlite3') as db:
                db.executescript('CREATE TABLE snapshots(id TEXT PRIMARY KEY,created REAL,status TEXT,files INTEGER,bytes INTEGER,errors INTEGER,excluded INTEGER,signature TEXT);CREATE TABLE files(snapshot TEXT,path BLOB,size INTEGER,mtime_ns INTEGER,digest TEXT);CREATE INDEX files_snapshot ON files(snapshot);')
        else:
            if any(target.iterdir()):raise ValueError('Pour créer une synchronisation, choisissez un dossier de destination vide. Les fichiers ajoutés ensuite par un tiers seront traités comme des conflits.')
            plan['remember_key']=False
        with self.lock:
            self.plans[identifier]=plan;self._save()
            if plan['remember_key']:
                try:self._save_keys()
                except OSError:
                    plan['remember_key']=False;self._save()
                    raise ValueError('Plan créé et déverrouillé, mais la clé n’a pas pu être mémorisée. Conservez la phrase secrète.') from None
        return {'ok':True,'id':identifier}

    def import_vault(self,path,password,remember=False):
        vault=checked_path(path,self.policy,write=True)
        config_file=vault/'atlas-vault.json'
        if config_file.stat().st_size>65536:raise ValueError('Métadonnées de coffre trop volumineuses.')
        config=json.loads(config_file.read_text(encoding='utf-8'))
        if config.get('schema')!=1 or config.get('kdf')!='scrypt-32768-8-1' or not re.fullmatch(r'[a-f0-9]{32}',str(config.get('id',''))) or len(unb64(config.get('salt','')))!=16 or len(unb64(config.get('wrapped_key','')))!=60:raise ValueError('Format de coffre non reconnu.')
        try:key=decrypt_value(password_key(password,unb64(config['salt'])),unb64(config['wrapped_key']))
        except Exception:raise ValueError('Phrase secrète incorrecte ou coffre endommagé.') from None
        identifier=config['id']
        if identifier not in self.plans:
            self.plans[identifier]={'id':identifier,'name':'Coffre importé','source':'','target':str(vault.parent),'vault':str(vault),'mode':'backup','interval':0,'enabled':False,'exclude':[],'remember_key':bool(remember),'created':time.time(),'last_run':None,'next_run':None,'last_status':'imported','last_message':'Coffre importé pour restauration. Aucune source associée.'}
        self.keys[identifier]=key;self.plans[identifier]['remember_key']=bool(remember);self._save()
        if remember:self._save_keys()
        return {'ok':True,'id':identifier}

    def unlock(self,identifier,password,remember=False):
        plan=self._plan(identifier)
        if plan['mode']!='backup':raise ValueError('Ce plan n’est pas un coffre chiffré.')
        return self.import_vault(plan['vault'],password,remember)

    def _plan(self,identifier):
        if not isinstance(identifier,str) or identifier not in self.plans:raise ValueError('Plan de protection introuvable.')
        return self.plans[identifier]

    def set_enabled(self,identifier,enabled):
        if type(enabled) is not bool:raise ValueError('État du plan invalide.')
        with self.lock:
            plan=self._plan(identifier)
            if enabled and (not plan['source'] or not plan['interval']):raise ValueError('Ce plan est manuel ou réservé à la restauration.')
            plan['enabled']=enabled;plan['next_run']=time.time()+10 if enabled else None;self._save()
        return {'ok':True}

    def _gate(self):
        if self.cancel.is_set() or self.stop.is_set():raise InterruptedError('Opération arrêtée ; les versions antérieures et les sources sont conservées.')

    def _sample(self,path,error,kind='errors'):
        with self.lock:
            self.state[kind]+=1
            if len(self.state['samples'])<40:self.state['samples'].append({'path':str(path),'reason':str(error)})

    def _prepare_inventory(self,plan,path):
        with database(path) as db:
            db.executescript('CREATE TABLE dirs(path TEXT PRIMARY KEY,relative TEXT,done INTEGER DEFAULT 0);CREATE TABLE files(relative TEXT PRIMARY KEY,path TEXT,size INTEGER,mtime_ns INTEGER,ino TEXT,dev TEXT);')
            db.execute('INSERT INTO dirs(path,relative) VALUES(?,?)',(plan['source'],''));db.commit()
            while row:=db.execute('SELECT path,relative FROM dirs WHERE done=0 LIMIT 1').fetchone():
                self._gate()
                try:
                    source=checked_path(row['path'],self.policy)
                    with os.scandir(source) as entries:
                        for entry in entries:
                            self._gate();relative=(PurePosixPath(row['relative'])/entry.name).as_posix()
                            try:
                                if any(fnmatch.fnmatchcase(relative.casefold(),pattern.casefold()) or fnmatch.fnmatchcase(entry.name.casefold(),pattern.casefold()) for pattern in plan['exclude']):raise ValueError('Exclusion personnalisée')
                                if entry.name.startswith('.atlas-') or entry.is_dir(follow_symlinks=False) and (Path(entry.path)/'atlas-vault.json').is_file():raise ValueError('Données internes de transfert ou coffre de sauvegarde exclu')
                                item=checked_path(entry.path,self.policy,write=True)
                                if item.is_dir():db.execute('INSERT INTO dirs(path,relative) VALUES(?,?)',(str(item),relative))
                                else:
                                    info=fingerprint(item);db.execute('INSERT INTO files VALUES(?,?,?,?,?,?)',(relative,str(item),info['size'],info['mtime_ns'],info['ino'],info['dev']))
                                    with self.lock:self.state['files']+=1;self.state['bytes']+=info['size'];self.state['current']=str(item)
                            except (OSError,ValueError) as exc:self._sample(entry.path,exc,'excluded')
                except (OSError,ValueError) as exc:self._sample(row['path'],exc)
                db.execute('UPDATE dirs SET done=1 WHERE path=?',(row['path'],));db.commit()

    def run(self,identifier,manual=True):
        with self.operation_lock,self.lock:
            plan=dict(self._plan(identifier))
            if self.snapshot()['active'] or not self.can_run():raise ValueError('Une analyse, maintenance ou un transfert est en cours.')
            if not plan['source']:raise ValueError('Ce coffre importé est réservé à la restauration.')
            if plan['mode']=='backup' and identifier not in self.keys:raise ValueError('Déverrouillez le coffre ou mémorisez sa clé pour les tâches automatiques.')
            self.cancel.clear();self.state={'status':'inventory','id':secrets.token_hex(16),'plan':identifier,'name':plan['name'],'started':time.time(),'files':0,'done':0,'bytes':0,'copied':0,'current':'','errors':0,'excluded':0,'conflicts':0,'samples':[],'message':'Inventaire des fichiers à protéger.'}
            self.worker=threading.Thread(target=self._run,args=(plan,),daemon=True);self.worker.start()
        return {'ok':True}

    def _run(self,plan):
        folder=self.directory/self.state['id'];inventory=folder/'inventory.sqlite3'
        try:
            folder.mkdir(parents=True,exist_ok=True)
            source=checked_path(plan['source'],self.policy);target=checked_path(plan['target'],self.policy,write=True)
            if not source.is_dir() or not target.is_dir() or contained(str(source),str(target)) or contained(str(target),str(source)):raise ValueError('Le périmètre du plan a changé ou ses dossiers ne sont plus séparés.')
            self._gate()
            self._prepare_inventory(plan,inventory)
            if self.state['errors']:raise ValueError('Des dossiers sources sont inaccessibles. Aucune version complète ni suppression de synchronisation ne sera publiée.')
            with self.lock:self.state.update(status=plan['mode'],message='Protection des fichiers en cours.')
            if plan['mode']=='backup':self._backup(plan,inventory)
            else:self._sync(plan,inventory)
            result={'status':'review' if self.state['errors'] or self.state['excluded'] or self.state['conflicts'] else 'complete','message':'Opération terminée. Consultez les exclusions et conflits.','finished':time.time()}
        except InterruptedError as exc:
            result={'status':'cancelled','message':str(exc),'finished':time.time()}
        except Exception as exc:
            result={'status':'error','message':str(exc),'finished':time.time()}
        finally:
            with self.lock:
                self.state.update(result)
                current=self.plans[plan['id']];current.update(last_run=time.time(),last_status=self.state['status'],last_message=self.state['message'],next_run=time.time()+max(300,plan['interval']*60) if current['enabled'] else None)
                try:self._save();json_write(folder/'result.json',self.state)
                except OSError as exc:self.state.update(status='error',message='La tâche est terminée mais son journal n’a pas pu être enregistré : '+str(exc))
            try:inventory.unlink(missing_ok=True)
            except OSError:pass

    def _source(self,row):
        path=checked_path(row['path'],self.policy,write=True);identity={k:row[k] for k in ('size','mtime_ns','ino','dev')}
        if fingerprint(path)!=identity:raise ValueError('Le fichier a changé depuis l’inventaire.')
        return path,identity

    def _backup(self,plan,inventory):
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
        vault=checked_path(plan['vault'],self.policy,write=True);key=self.keys[plan['id']];snapshot=self.state['id']
        with database(vault/'catalog.sqlite3') as db,database(inventory) as files:
            db.execute('INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,?)',(snapshot,time.time(),'incomplete',0,0,0,0,''));db.commit()
            for row in files.execute('SELECT * FROM files ORDER BY relative'):
                self._gate();temporary=None
                try:
                    source,identity=self._source(row);nonce=os.urandom(12);cipher=Cipher(algorithms.AES(key),modes.GCM(nonce)).encryptor();cipher.authenticate_additional_data(MAGIC)
                    if row['size']+64*1024**2>shutil.disk_usage(vault).free:raise ValueError('Espace libre insuffisant pour sauvegarder ce fichier.')
                    temporary=vault/'objects'/('.partial-'+secrets.token_hex(16));digest=hashlib.sha256();written=0
                    with source.open('rb') as input_file,temporary.open('xb') as output:
                        if stat_fingerprint(os.fstat(input_file.fileno()))!=identity:raise ValueError('Le fichier ouvert a été remplacé.')
                        output.write(MAGIC+nonce)
                        while chunk:=input_file.read(4*1024**2):
                            self._gate();written+=len(chunk)
                            if written>row['size']:raise ValueError('Le fichier source a grandi.')
                            digest.update(chunk);output.write(cipher.update(chunk))
                            with self.lock:self.state['copied']+=len(chunk);self.state['current']=str(source)
                        output.write(cipher.finalize());output.write(cipher.tag);output.flush();os.fsync(output.fileno())
                        if stat_fingerprint(os.fstat(input_file.fileno()))!=identity or fingerprint(source)!=identity or written!=row['size']:raise ValueError('Source modifiée pendant la sauvegarde.')
                    hashed=object_id(key,digest.digest());target=vault/'objects'/hashed
                    checked_path(str(vault/'objects'),self.policy,write=True)
                    if target.exists():temporary.unlink();temporary=None
                    else:os.rename(temporary,target);temporary=None
                    # Verify authenticated ciphertext and SHA-256 before publishing this entry.
                    self._read_object(target,key,hashed)
                    db.execute('INSERT INTO files VALUES(?,?,?,?,?)',(snapshot,encrypt_value(key,row['relative'].encode()),row['size'],row['mtime_ns'],hashed));db.commit()
                    with self.lock:self.state['done']+=1
                except InterruptedError:raise
                except Exception as exc:self._sample(row['path'],exc)
                finally:
                    if temporary:
                        try:temporary.unlink(missing_ok=True)
                        except OSError:pass
            status='review' if self.state['errors'] or self.state['excluded'] else 'complete'
            saved_bytes=db.execute('SELECT COALESCE(SUM(size),0) FROM files WHERE snapshot=?',(snapshot,)).fetchone()[0]
            db.execute('UPDATE snapshots SET status=?,files=?,bytes=?,errors=?,excluded=? WHERE id=?',(status,self.state['done'],saved_bytes,self.state['errors'],self.state['excluded'],snapshot))
            signature=self._catalog_signature(db,snapshot,key)
            db.execute('UPDATE snapshots SET signature=? WHERE id=?',(signature,snapshot))

    def _catalog_signature(self,db,snapshot,key):
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        signing=HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'Atlas vault catalog authentication v1').derive(key)
        row=db.execute('SELECT id,created,status,files,bytes,errors,excluded FROM snapshots WHERE id=?',(snapshot,)).fetchone()
        if not row:raise ValueError('Version de sauvegarde absente.')
        digest=hmac.new(signing,b'Atlas snapshot v1\0',hashlib.sha256);digest.update(json.dumps(dict(row),sort_keys=True,separators=(',',':')).encode())
        count=0
        for file in db.execute('SELECT path,size,mtime_ns,digest FROM files WHERE snapshot=? ORDER BY rowid',(snapshot,)):
            data=dict(file);data['path']=b64(data['path']);digest.update(json.dumps(data,sort_keys=True,separators=(',',':')).encode());count+=1
        if count!=row['files']:raise ValueError('Le catalogue de cette version est incomplet ou a été modifié.')
        return digest.hexdigest()

    def _validate_catalog(self,db,snapshot,key):
        row=db.execute('SELECT signature,status FROM snapshots WHERE id=?',(snapshot,)).fetchone()
        if not row or row['status'] not in {'complete','review'} or not row['signature'] or not hmac.compare_digest(row['signature'],self._catalog_signature(db,snapshot,key)):
            raise ValueError('Catalogue non authentifié, incomplet ou modifié. Cette version ne peut pas être restaurée automatiquement.')

    def _read_object(self,path,key,expected,output=None):
        from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
        if not isinstance(expected,str) or not re.fullmatch(r'[a-f0-9]{64}',expected):raise ValueError('Identifiant d’objet de sauvegarde invalide.')
        path=checked_path(str(path),self.policy,write=True)
        digest=hashlib.sha256()
        with path.open('rb') as file:
            header=file.read(len(MAGIC)+12)
            if header[:len(MAGIC)]!=MAGIC:raise ValueError('Objet chiffré invalide.')
            file.seek(-16,2);tag=file.read(16);length=file.tell()-16-len(header);file.seek(len(header))
            cipher=Cipher(algorithms.AES(key),modes.GCM(header[len(MAGIC):],tag)).decryptor();cipher.authenticate_additional_data(MAGIC)
            while length>0:
                self._gate();chunk=file.read(min(4*1024**2,length))
                if not chunk:raise ValueError('Objet incomplet.')
                length-=len(chunk);plain=cipher.update(chunk);digest.update(plain)
                if output:output.write(plain)
            plain=cipher.finalize();digest.update(plain)
            if output:output.write(plain)
        if object_id(key,digest.digest())!=expected:raise ValueError('Empreinte de sauvegarde incorrecte.')

    def versions(self,identifier,offset=0):
        plan=self._plan(identifier)
        if plan['mode']!='backup':return {'items':[]}
        vault=checked_path(plan['vault'],self.policy,write=True)
        offset=max(0,int(offset))
        with database(vault/'catalog.sqlite3') as db:
            total=db.execute('SELECT COUNT(*) FROM snapshots').fetchone()[0]
            rows=[dict(r) for r in db.execute('SELECT id,created,status,files,bytes,errors,excluded,signature FROM snapshots ORDER BY created DESC LIMIT 100 OFFSET ?',(offset,))]
            for row in rows:row['authenticated']=bool(row.pop('signature',None))
        return {'items':rows,'unlocked':identifier in self.keys,'offset':offset,'total':total,'limit':100}

    def version_files(self,identifier,snapshot,offset=0):
        plan=self._plan(identifier);key=self.keys.get(identifier)
        if not key:raise ValueError('Déverrouillez le coffre.')
        if not isinstance(snapshot,str) or not re.fullmatch(r'[a-f0-9]{32}',snapshot):raise ValueError('Version de sauvegarde invalide.')
        with database(Path(plan['vault'])/'catalog.sqlite3') as db:
            db.execute('BEGIN');self._validate_catalog(db,snapshot,key)
            total=db.execute('SELECT COUNT(*) FROM files WHERE snapshot=?',(snapshot,)).fetchone()[0]
            rows=[dict(r) for r in db.execute('SELECT rowid,* FROM files WHERE snapshot=? LIMIT 100 OFFSET ?',(snapshot,max(0,int(offset))))]
        for row in rows:row['path']=decrypt_value(key,row['path']).decode('utf-8')
        return {'items':rows,'total':total,'offset':max(0,int(offset)),'limit':100}

    def restore(self,identifier,snapshot,destination,word):
        if word!='RESTAURER':raise ValueError('Saisissez RESTAURER pour confirmer.')
        if not isinstance(snapshot,str) or not re.fullmatch(r'[a-f0-9]{32}',snapshot):raise ValueError('Version de sauvegarde invalide.')
        with self.operation_lock,self.lock:
            if self.snapshot()['active'] or not self.can_run():raise ValueError('Une opération est en cours.')
            plan=dict(self._plan(identifier));target=checked_path(destination,self.policy,write=True)
            if not target.is_dir():raise ValueError('Choisissez un dossier existant pour la restauration.')
            if identifier not in self.keys:raise ValueError('Déverrouillez le coffre.')
            with database(Path(plan['vault'])/'catalog.sqlite3') as db:
                self._validate_catalog(db,snapshot,self.keys[identifier])
            if contained(str(target),plan['vault']) or contained(plan['vault'],str(target)):raise ValueError('Restaurez dans un dossier séparé du coffre.')
            self.cancel.clear();job=secrets.token_hex(16);self.state={'status':'restore','id':job,'plan':identifier,'name':plan['name'],'started':time.time(),'files':0,'done':0,'bytes':0,'copied':0,'current':'','errors':0,'excluded':0,'conflicts':0,'samples':[],'message':'Restauration vers un nouveau dossier, sans écrasement.'}
            folder=target/('Atlas-Restore-'+snapshot[:8]+'-'+job[:6]);folder.mkdir(exist_ok=False)
            self.worker=threading.Thread(target=self._restore,args=(plan,snapshot,folder),daemon=True);self.worker.start()
        return {'ok':True,'destination':str(folder)}

    def _restore(self,plan,snapshot,folder):
        try:
            key=self.keys[plan['id']];vault=checked_path(plan['vault'],self.policy,write=True)
            with database(vault/'catalog.sqlite3') as db:
                db.execute('BEGIN');self._validate_catalog(db,snapshot,key)
                for row in db.execute('SELECT * FROM files WHERE snapshot=?',(snapshot,)):
                    self._gate();temporary=None
                    try:
                        relative=PurePosixPath(decrypt_value(key,row['path']).decode('utf-8'))
                        if relative.is_absolute() or '..' in relative.parts or any(':' in p or '\\' in p for p in relative.parts):raise ValueError('Chemin restauré invalide.')
                        target=folder/Path(*relative.parts)
                        if not contained(str(target),str(folder)):raise ValueError('Chemin hors restauration.')
                        checked_path(str(target),self.policy,write=True,must_exist=False);target.parent.mkdir(parents=True,exist_ok=True)
                        temporary=target.with_name('.atlas-transfer-'+secrets.token_hex(12)+'.partial')
                        with temporary.open('xb') as output:self._read_object(vault/'objects'/row['digest'],key,row['digest'],output);output.flush();os.fsync(output.fileno())
                        if temporary.stat().st_size!=row['size']:raise ValueError('Taille restaurée incorrecte.')
                        checked_path(str(target.parent),self.policy,write=True)
                        if target.exists():raise ValueError('La destination a été créée par un autre processus.')
                        if os.name=='nt':os.rename(temporary,target)
                        else:os.link(temporary,target);temporary.unlink()
                        temporary=None;os.utime(target,ns=(row['mtime_ns'],row['mtime_ns']))
                        with self.lock:self.state['done']+=1;self.state['copied']+=row['size'];self.state['current']=str(target)
                    except InterruptedError:raise
                    except Exception as exc:self._sample('Restauration',exc)
                    finally:
                        if temporary:temporary.unlink(missing_ok=True)
            with self.lock:self.state.update(status='review' if self.state['errors'] else 'complete',finished=time.time(),message='Restauration terminée vers '+str(folder))
        except Exception as exc:
            with self.lock:self.state.update(status='cancelled' if isinstance(exc,InterruptedError) else 'error',finished=time.time(),message=str(exc))

    def _sync(self,plan,inventory):
        target=checked_path(plan['target'],self.policy,write=True);catalog=self.directory/('sync-'+plan['id']+'.sqlite3');history=target/'.atlas-sync-history'/self.state['id']
        with database(catalog) as state,database(inventory) as files:
            state.execute('CREATE TABLE IF NOT EXISTS files(relative TEXT PRIMARY KEY,source_hash TEXT,target_hash TEXT)')
            for row in files.execute('SELECT * FROM files ORDER BY relative'):
                self._gate();temporary=None
                try:
                    source,identity=self._source(row);destination=checked_path(str(target/Path(*PurePosixPath(row['relative']).parts)),self.policy,write=True,must_exist=False)
                    previous=state.execute('SELECT * FROM files WHERE relative=?',(row['relative'],)).fetchone()
                    existing=self._hash(destination) if destination.is_file() else None
                    if destination.exists() and (not previous or existing!=previous['target_hash']):
                        self._sample(destination,'Fichier de destination créé ou modifié indépendamment : conflit à résoudre.','conflicts');continue
                    destination.parent.mkdir(parents=True,exist_ok=True);checked_path(str(destination.parent),self.policy,write=True)
                    temporary=destination.with_name('.atlas-transfer-'+secrets.token_hex(12)+'.partial');digest=hashlib.sha256();size=0
                    with source.open('rb') as input_file,temporary.open('xb') as output:
                        if stat_fingerprint(os.fstat(input_file.fileno()))!=identity:raise ValueError('Le fichier source a changé.')
                        while chunk:=input_file.read(4*1024**2):
                            self._gate();size+=len(chunk)
                            if size>row['size']:raise ValueError('Source agrandie pendant la lecture.')
                            output.write(chunk);digest.update(chunk)
                        output.flush();os.fsync(output.fileno())
                        if stat_fingerprint(os.fstat(input_file.fileno()))!=identity or fingerprint(source)!=identity or size!=row['size']:raise ValueError('Source modifiée pendant la synchronisation.')
                    hashed=digest.hexdigest()
                    if self._hash(temporary)!=hashed:raise ValueError('La copie de synchronisation ne correspond pas.')
                    if previous and hashed==previous['source_hash'] and existing==hashed:temporary.unlink();temporary=None
                    else:
                        if destination.exists():
                            if self._hash(destination)!=existing:raise ValueError('Conflit : la destination a changé pendant la copie.')
                            saved=history/Path(*PurePosixPath(row['relative']).parts);checked_path(str(saved),self.policy,write=True,must_exist=False);saved.parent.mkdir(parents=True,exist_ok=True)
                            os.rename(destination,saved)
                        checked_path(str(destination.parent),self.policy,write=True)
                        if os.name=='nt':os.rename(temporary,destination)
                        else:os.link(temporary,destination);temporary.unlink()
                        temporary=None
                    state.execute('INSERT OR REPLACE INTO files VALUES(?,?,?)',(row['relative'],hashed,hashed));state.commit()
                    with self.lock:self.state['done']+=1;self.state['copied']+=row['size'];self.state['current']=str(source)
                except InterruptedError:raise
                except Exception as exc:self._sample(row['path'],exc)
                finally:
                    if temporary:temporary.unlink(missing_ok=True)
            # Source deletions never delete the destination automatically.
            for row in state.execute('SELECT relative FROM files'):
                if not files.execute('SELECT 1 FROM files WHERE relative=?',(row['relative'],)).fetchone():self._sample(row['relative'],'Absent à la source : copie conservée à destination.','conflicts')

    def _hash(self,path):
        checked_path(str(path),self.policy,write=True);digest=hashlib.sha256()
        with Path(path).open('rb') as file:
            while chunk:=file.read(4*1024**2):self._gate();digest.update(chunk)
        return digest.hexdigest()

    def start_scheduler(self):
        if self.scheduler:return
        def schedule():
            while not self.stop.wait(10):
                if self.paused or self.snapshot()['active']:continue
                for plan in list(self.plans.values()):
                    if plan['enabled'] and (plan.get('next_run') or 0)<=time.time():
                        try:self.run(plan['id'],manual=False)
                        except (OSError,ValueError) as exc:
                            with self.lock:plan.update(next_run=time.time()+300,last_status='waiting',last_message=str(exc));self._save()
                        break
        self.scheduler=threading.Thread(target=schedule,daemon=True);self.scheduler.start()

    def close(self):
        self.stop.set();self.cancel.set()
        if self.worker and self.worker.is_alive():self.worker.join(10)
