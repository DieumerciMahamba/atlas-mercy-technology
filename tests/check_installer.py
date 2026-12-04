"""Isolated Windows installer round-trip; no user installation is modified.

Uses a unique uninstall registry ID, no shortcuts, a workspace test directory,
and an environment without Python on PATH for the installed application.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from urllib.request import Request, urlopen

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from atlas import __version__


def main():
    if os.name!='nt':
        raise SystemExit('Windows is required for the installer round-trip.')
    import winreg
    results=(ROOT/'test-results').resolve()
    results.mkdir(exist_ok=True)
    compiler=ROOT/'.atlas/tools/inno/ISCC.exe'
    if not compiler.is_file():
        found=shutil.which('ISCC.exe')
        compiler=Path(found) if found else compiler
    app_id=str(uuid.uuid4()).upper()
    with tempfile.TemporaryDirectory(prefix='installer-roundtrip-',dir=results) as tmp:
        base=Path(tmp).resolve()
        if not base.is_relative_to(results):
            raise RuntimeError('Test directory escaped its intended workspace.')
        install=base/'installed'
        output=base/'setup'
        output.mkdir()
        log=base/'compile.log'
        with log.open('w',encoding='utf-8') as file:
            subprocess.run([str(compiler),'/Qp',f'/DAppId={app_id}',f'/DAppVersion={__version__}',f'/DOutputDir={output}',str(ROOT/'installer/Atlas.iss')],check=True,stdout=file,stderr=subprocess.STDOUT)
        setup=output/f'Atlas-Setup-{__version__}-x64.exe'
        install_args=[str(setup),'/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/NOICONS','/TASKS=',f'/DIR={install}',f'/LOG={base/"install.log"}']
        subprocess.run(install_args,check=True,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
        executable=install/'Atlas.exe'
        assert executable.is_file()
        assert (install/'_internal/python312.dll').is_file()
        assert not (install/'.atlas/preferences.json').exists(),'Build machine settings leaked into the installer'
        registry_key=f'Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{{{app_id}}}_is1'
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,registry_key) as key:
            assert winreg.QueryValueEx(key,'Publisher')[0]=='Mercy Technology'
        child_env=dict(os.environ)
        child_env['PATH']=str(Path(os.environ['WINDIR'])/'System32')+';'+os.environ['WINDIR']
        child_env.pop('PYTHONHOME',None)
        child_env.pop('PYTHONPATH',None)
        runtime=install/'.atlas/runtime.json'
        connection=None
        process=None

        def start():
            nonlocal connection,process
            process=subprocess.Popen([str(executable),'--no-browser'],env=child_env,creationflags=subprocess.CREATE_NO_WINDOW)
            for _ in range(450):
                if runtime.is_file():
                    try:
                        connection=json.loads(runtime.read_text(encoding='utf-8'))
                        api('state')
                        return
                    except (OSError,ValueError): pass
                time.sleep(.2)
            raise RuntimeError('Installed application did not start.')

        def api(path,body=None):
            headers={'X-Atlas-Token':connection['token']}
            if body is not None:headers['Content-Type']='application/json'
            req=Request(f"http://127.0.0.1:{connection['port']}/api/{path}",headers=headers,data=json.dumps(body).encode() if body is not None else None)
            with urlopen(req,timeout=10) as response:return json.load(response)

        def stop():
            if process and process.poll() is None:
                api('quit',{})
                process.wait(timeout=20)

        try:
            start()
            assert api('system')['version']==__version__
            api('preferences',{'theme':'dark','lastRoot':'','lastRoots':[]})
            # Reinstallation while idle must shut down this engine gracefully.
            subprocess.run(install_args,check=True,timeout=180,creationflags=subprocess.CREATE_NO_WINDOW)
            process.wait(timeout=20)
            assert not runtime.exists()
            assert json.loads((install/'.atlas/preferences.json').read_text(encoding='utf-8'))['theme']=='dark'
            # A simulated in-progress maintenance job must block the installer helper.
            job=install/'.atlas/jobs'/('a'*32)
            job.mkdir(parents=True)
            (job/'request.json').write_text(json.dumps({'action':'system_verify','created':time.time()}),encoding='utf-8')
            status=job/'status.json'
            status.write_text(json.dumps({'status':'running','pid':os.getpid(),'started':time.time()}),encoding='utf-8')
            check=subprocess.run([str(executable),'--stop-for-install'],env=child_env,creationflags=subprocess.CREATE_NO_WINDOW,timeout=30)
            assert check.returncode==3,'An active maintenance job was not protected'
            status.write_text(json.dumps({'status':'finished','results':[]}),encoding='utf-8')
            start()
            assert api('system')['preferences']['theme']=='dark'
            stop()
            uninstaller=install/'unins000.exe'
            subprocess.run([str(uninstaller),'/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART',f'/LOG={base/"uninstall.log"}'],check=True,timeout=120,creationflags=subprocess.CREATE_NO_WINDOW)
            for _ in range(150):
                if not executable.exists():break
                time.sleep(.2)
            assert not executable.exists()
            assert (install/'.atlas/preferences.json').is_file(),'Uninstall removed user preferences'
            try:winreg.OpenKey(winreg.HKEY_CURRENT_USER,registry_key)
            except FileNotFoundError:pass
            else:raise AssertionError('Test uninstall registration was not removed')
            # Inno's uninstaller uses a temporary worker. The launcher may exit
            # just before that worker closes its final log handle.
            uninstall_log=base/'uninstall.log'
            deadline=time.monotonic()+30
            while uninstall_log.exists():
                try:
                    uninstall_log.unlink()
                except PermissionError:
                    if time.monotonic()>=deadline:
                        raise
                    time.sleep(.2)
            report={'ok':True,'version':__version__,'checks':['isolated user installation','bundled Python DLL','no build-machine settings','registered uninstaller','runtime without Python on PATH','graceful upgrade','preferences preserved','active maintenance protected','uninstall + settings retention'],'repairs_executed':0}
            (results/'installer-check.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
            print(json.dumps(report))
        finally:
            stop()


if __name__=='__main__':
    main()
