"""Create a portable, consistent offline backup of SOC SQLite and lab notes.

Usage: python -X utf8 tools/backup_soc.py --output path/to/backup.zip
Use while the server is running: sqlite3.backup() snapshots WAL safely.
The archive may contain sensitive investigation content: keep it private.
"""
from __future__ import annotations
import argparse
from contextlib import closing
from datetime import datetime,timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import zipfile

ROOT=Path(__file__).resolve().parents[1]
DEFAULT_DB=ROOT/"data"/"incidents.sqlite3"
EXPORTS=("data/results.json","data/ground_truth.json","data/logs/signin.json")

def build_backup(output: Path, db_path: Path=DEFAULT_DB):
    output=Path(output).resolve()
    if not db_path.is_file():
        raise FileNotFoundError("SOC SQLite database not found; launch the application first")
    output.parent.mkdir(parents=True,exist_ok=True)
    if output.exists():
        raise FileExistsError("Backup file already exists; choose a new filename")
    with tempfile.TemporaryDirectory() as folder:
        snapshot=Path(folder)/"incidents.sqlite3"
        with closing(sqlite3.connect(f"file:{db_path.resolve().as_posix()}?mode=ro",uri=True)) as source:
            with closing(sqlite3.connect(snapshot)) as dest:
                source.backup(dest)
                if dest.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                    raise RuntimeError("SQLite snapshot integrity check failed")
        files={"data/incidents.sqlite3": snapshot}
        for name in EXPORTS:
            path=ROOT/name
            if path.is_file():files[name]=path
        manifest={"schema":"soc-backup-v1","created_utc":datetime.now(timezone.utc).isoformat(),
                  "includes":["SQLite cases, activity, evidence, review history, rule edits, triage notes, imported alerts and checkpoints"],
                  "files":{name:hashlib.sha256(path.read_bytes()).hexdigest() for name,path in files.items()}}
        tmp=output.with_name(output.name+".partial")
        try:
            with zipfile.ZipFile(tmp,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
                for name,path in files.items():
                    archive.write(path,name)
                archive.writestr("manifest.json",json.dumps(manifest,indent=2))
            if os.name!="nt":tmp.chmod(0o600)
            tmp.replace(output)
        finally:
            if tmp.exists():tmp.unlink()
    return {"path":str(output),"files":list(files),"sha256":hashlib.sha256(output.read_bytes()).hexdigest()}

def main():
    ap=argparse.ArgumentParser(description="Create consistent local SOC backup ZIP (contains case notes)")
    ap.add_argument("--output",type=Path,default=ROOT/"backups"/("soc-backup-"+datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")+".zip"))
    args=ap.parse_args()
    print(json.dumps(build_backup(args.output),indent=2))

if __name__=="__main__":
    main()
