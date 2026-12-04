"""Standalone OTA helper. Clients never interpret a remote command line."""
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from atlas.updater import apply_update

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(2)
    try:apply_update(sys.argv[1])
    except Exception:
        # Report failure via exit code; never show a debug dialog during OTA.
        raise SystemExit(1)
