"""Fetch the official, hash-verified Inno Setup compiler into the build workspace.

The compiler is installed in portable mode without system registration.
"""
import hashlib
import json
import os
import subprocess
import urllib.request
from pathlib import Path

VERSION = "7.1.1"
ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / ".atlas" / "tools"
COMPILER = TOOLS / "inno" / "ISCC.exe"


def main():
    if COMPILER.is_file():
        print(COMPILER)
        return
    name = f"innosetup-{VERSION}-x64.exe"
    request = urllib.request.Request("https://api.github.com/repos/jrsoftware/issrc/releases/tags/is-7_1_1", headers={"User-Agent": "Atlas-MercyTechnology-Build", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        release = json.load(response)
    asset = next(a for a in release["assets"] if a["name"] == name)
    expected = asset.get("digest", "")
    if not expected.startswith("sha256:") or len(expected) != 71:
        raise RuntimeError("Official release does not provide the expected SHA-256 digest.")
    target = TOOLS / "downloads" / name
    target.parent.mkdir(parents=True, exist_ok=True)
    urllib.request.urlretrieve(asset["browser_download_url"], target)
    actual = hashlib.sha256(target.read_bytes()).hexdigest()
    if actual != expected.removeprefix("sha256:"):
        raise RuntimeError("Compiler integrity verification failed.")
    print(f"Official Inno Setup {VERSION}: SHA-256 verified", flush=True)
    result = subprocess.run([str(target), "/PORTABLE=1", "/CURRENTUSER", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/SP-", "/NORESTART", "/NOICONS", f"/DIR={COMPILER.parent}"], timeout=240, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
    if result.returncode or not COMPILER.is_file():
        raise RuntimeError(f"Portable compiler installation failed: {result.returncode}")
    print(COMPILER)


if __name__ == "__main__":
    main()
