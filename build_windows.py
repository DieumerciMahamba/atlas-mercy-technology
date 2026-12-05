"""Build a portable Windows executable using a local PyInstaller install.

python -m pip install --target .atlas/build-tools -r requirements-build.txt
python -S build_windows.py
"""
from pathlib import Path
from importlib import metadata
import shutil
import sys

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root / ".atlas" / "build-tools"))

import PyInstaller.__main__

PyInstaller.__main__.run([
    str(root/'scripts/update_helper.py'),'--onefile','--windowed','--name=AtlasUpdater','--noconfirm','--noupx',
    '--distpath='+str(root/'.atlas/helper-dist'),'--workpath='+str(root/'.atlas/helper-build'),'--specpath='+str(root/'.atlas'),
    '--paths='+str(root),'--add-data='+str(root/'atlas/update-public-key.json')+':atlas',
])
PyInstaller.__main__.run([
    str(root / "app.py"),
    "--onedir", "--windowed", "--name=Atlas", "--noconfirm", "--noupx",
    "--distpath="+str(root / "dist"),
    "--workpath="+str(root / ".atlas" / "build"),
    "--specpath="+str(root / ".atlas"),
    "--add-data="+str(root / "web")+":web",
    "--add-data="+str(root / "assets/atlas.ico")+":assets",
    "--add-data="+str(root / "atlas/update-public-key.json")+":atlas",
    "--add-data="+str(root / ".atlas/helper-dist/AtlasUpdater.exe")+":.",
    "--add-data="+str(root / "LICENSE")+":licenses",
    "--add-data="+str(root / "THIRD_PARTY_NOTICES.md")+":licenses",
    "--add-data="+str(Path(sys.base_prefix) / "LICENSE.txt")+":licenses/python",
    "--icon="+str(root / "assets" / "atlas.ico"),
    "--hidden-import=tkinter", "--hidden-import=tkinter.filedialog",
])
for filename in ("README.md", "LICENSE", "THIRD_PARTY_NOTICES.md"):
    shutil.copy2(root/filename, root/"dist"/"Atlas"/filename)
for package in ('cryptography','qrcode','cffi','pycparser','colorama'):
    distribution=metadata.distribution(package)
    for entry in distribution.files or []:
        if 'license' in str(entry).lower() and distribution.locate_file(entry).is_file():
            target=root/'dist/Atlas/licenses'/package/Path(str(entry)).name
            target.parent.mkdir(parents=True,exist_ok=True)
            shutil.copy2(distribution.locate_file(entry),target)
print("Exécutable prêt :", root / "dist" / "Atlas" / "Atlas.exe")
