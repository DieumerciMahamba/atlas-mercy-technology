"""Package the verified Windows folder and the public source, without local data."""
import json
import hashlib
import shutil
import sys
import zipfile
from pathlib import Path

root=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(root))
from atlas import __version__
portable=root/"dist"/"Atlas"
for name in ("README.md","LICENSE","THIRD_PARTY_NOTICES.md"):
    shutil.copy2(root/name,portable/name)
binary_zip=root/"dist"/f"Atlas-{__version__}-Windows-x64.zip"
source_zip=root/"dist"/f"Atlas-{__version__}-Source.zip"
with zipfile.ZipFile(binary_zip,"w",zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
    for path in portable.rglob('*'):
        if path.is_file() and '.atlas' not in path.relative_to(portable).parts:
            archive.write(path,Path('Atlas')/path.relative_to(portable))
with zipfile.ZipFile(source_zip,"w",zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
    files=[root/name for name in ('.gitignore','.gitattributes','app.py','build_windows.py','requirements-build.txt','requirements-runtime.txt','Lancer Atlas.cmd','README.md','LICENSE','THIRD_PARTY_NOTICES.md','CONTRIBUTING.md','SECURITY.md')]
    for directory in ('atlas','web','assets','tests','scripts','installer','docs','.github'):
        files.extend(path for path in (root/directory).rglob('*') if path.is_file() and '__pycache__' not in path.parts and path.suffix in {'.py','.js','.css','.html','.svg','.ico','.iss','.txt','.md','.yml','.yaml','.json','.ps1'})
    for path in files:
        archive.write(path,Path('Atlas-source')/path.relative_to(root))
artifacts=[binary_zip,source_zip]
setup=root/'dist'/f'Atlas-Setup-{__version__}-x64.exe'
if setup.is_file(): artifacts.insert(0,setup)
manifest=root/'dist/atlas-update.json'
if manifest.is_file():artifacts.append(manifest)
checksums=root/'dist'/'SHA256SUMS.txt'
checksums.write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.name+'\n' for p in artifacts),encoding='ascii')
print(json.dumps({'windows':str(binary_zip),'windows_bytes':binary_zip.stat().st_size,'source':str(source_zip),'source_bytes':source_zip.stat().st_size,'checksums':str(checksums)},ensure_ascii=True))
