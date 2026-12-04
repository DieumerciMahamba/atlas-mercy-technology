"""Compile the standalone Windows installer after build_windows.py."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from atlas import __version__


def main():
    compiler = os.environ.get("INNO_ISCC") or shutil.which("ISCC.exe")
    candidates = [ROOT/".atlas/tools/inno/ISCC.exe"]
    for env in ("ProgramFiles", "ProgramFiles(x86)"):
        if os.environ.get(env):
            candidates += [Path(os.environ[env])/f"Inno Setup {v}/ISCC.exe" for v in (7, 6)]
    if not compiler:
        compiler = next((str(p) for p in candidates if p.is_file()), None)
    if not compiler:
        raise SystemExit("Inno Setup introuvable. Lancez python scripts/bootstrap_inno.py.")
    if not (ROOT/"dist/Atlas/Atlas.exe").is_file():
        raise SystemExit("Compilez d’abord l’application : python -S build_windows.py")
    subprocess.run([compiler, "/Qp", f"/DAppVersion={__version__}", str(ROOT/"installer/Atlas.iss")], check=True, cwd=ROOT)
    print(ROOT/f"dist/Atlas-Setup-{__version__}-x64.exe")


if __name__ == "__main__":
    main()
