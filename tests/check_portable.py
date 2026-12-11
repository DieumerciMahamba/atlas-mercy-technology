"""Exercise the packaged engine over loopback; no Windows UI or repairs."""
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

root=Path(__file__).resolve().parent.parent
exe=root/'dist'/'Atlas'/'Atlas.exe'
runtime=exe.parent/'.atlas'/'runtime.json'
started=time.monotonic()
proc=subprocess.Popen([str(exe),'--no-browser'],creationflags=subprocess.CREATE_NO_WINDOW if os.name=='nt' else 0)
connection=None
try:
    for _ in range(450):
        if runtime.exists():
            try:
                connection=json.loads(runtime.read_text(encoding='utf-8'))
                origin=f"http://127.0.0.1:{connection['port']}"
                req=Request(origin+'/api/state',headers={'X-Atlas-Token':connection['token']})
                with urlopen(req,timeout=2) as r:
                    json.load(r)
                break
            except (OSError,ValueError):
                connection=None
        time.sleep(.2)
    if not connection:
        raise RuntimeError('Le paquet portable ne répond pas.')
    def api(path,body=None):
        headers={'X-Atlas-Token':connection['token']}
        if body is not None: headers['Content-Type']='application/json'
        request=Request(origin+'/api/'+path,data=json.dumps(body).encode() if body is not None else None,headers=headers)
        with urlopen(request,timeout=10) as response: return json.load(response)
    system=api('system')
    assert system['version']=='4.1.0'
    components=api('quick-share/components')
    assert components['https'] and components['qr'] and not components['network_listener_started']
    api('quick-share/networks',{})
    for _ in range(100):
        sharing=api('quick-share')
        if sharing['network']['status'] not in {'idle','loading'}:break
        time.sleep(.1)
    assert sharing['network']['status']=='complete',sharing['network']['error']
    assert not sharing['active'],'Network inventory unexpectedly opened reception'
    for file in ['index.html','style.css','modern.css','motion.css','app.js','toolkit.js','operations.js','workbench.js','workbench.css','interaction.js','interaction.css','resilience.js','access.js','share.js','share.css','resilience.css','launch.css']:
        with urlopen(origin+'/'+file,timeout=10) as r: content=r.read()
        assert hashlib.sha256(content).digest()==hashlib.sha256((root/'web'/file).read_bytes()).digest(),file
    with tempfile.TemporaryDirectory(prefix='atlas-portable-') as tmp:
        base=Path(tmp)
        a,b=base/'volume-a',base/'volume-b'
        a.mkdir(); b.mkdir()
        (a/'sample-a.txt').write_text('Atlas',encoding='utf-8')
        (b/'sample-b.txt').write_text('Mercy Technology',encoding='utf-8')
        api('scan',{'paths':[str(a),str(b)]})
        for _ in range(100):
            state=api('state')
            if state['status']!='scanning':break
            time.sleep(.05)
        assert state['status']=='complete',state
        assert state['files']==2
        assert len(state['roots'])==2
        tasks=api('maintenance')
        assert len(tasks['tasks'])>=6 and any(t['id']=='usb_format' for t in tasks['tasks'])
        preview=api('maintenance/preview',{'action':'system_verify'})
        assert preview['word']=='DIAGNOSTIQUER'
        try:api('maintenance/launch',{'token':preview['token'],'confirmation':'incorrect'})
        except HTTPError as error:assert error.code==400
        else:raise AssertionError('Une confirmation incorrecte a été acceptée.')
        assert not api('maintenance')['jobs']
        vault_target=base/'vault';vault_target.mkdir();restore_target=base/'restore';restore_target.mkdir()
        plan=api('backup/configure',{'mode':'backup','name':'Portable fixture','source':str(a),'target':str(vault_target),'password':'Portable fixture recovery phrase','interval':0})['id']
        api('backup/run',{'id':plan})
        for _ in range(150):
            backup=api('backup')
            if not backup['active']:break
            time.sleep(.1)
        assert backup['operation']['status']=='complete',backup
        snapshot=api('backup/versions?id='+plan)['items'][0]['id']
        restored=api('backup/restore',{'id':plan,'snapshot':snapshot,'destination':str(restore_target),'confirmation':'RESTAURER'})
        for _ in range(150):
            backup=api('backup')
            if not backup['active']:break
            time.sleep(.1)
        assert backup['operation']['status']=='complete',backup
        assert (Path(restored['destination'])/'sample-a.txt').read_text(encoding='utf-8')=='Atlas'
        assert any(t['id']=='access_allow' for t in tasks['tasks'])
    api('preferences',{'lastRoot':'','lastRoots':[],'interval':0,'autoStart':False,'theme':'light'})
    print(json.dumps({'ok':True,'version':system['version'],'resources':'identical to source','multi_root_files':2,'encrypted_backup_and_restore':True,'maintenance_confirmation':'rejected incorrect word','repairs_executed':0,'total_check_seconds':round(time.monotonic()-started,2)},ensure_ascii=True))
finally:
    if connection:
        try:api('quit',{})
        except OSError:pass
    try:proc.wait(timeout=15)
    except subprocess.TimeoutExpired:pass
