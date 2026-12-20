import argparse, sqlite3, zipfile
from pathlib import Path, PurePosixPath

parser = argparse.ArgumentParser(description="Regar Shaadi backup restore drill (does not overwrite live data)")
parser.add_argument("backup", help="Backup ZIP file")
parser.add_argument("--target", default="restore_test", help="New/empty destination directory")
args = parser.parse_args()
archive = Path(args.backup).resolve()
target = Path(args.target).resolve()
if target.exists() and any(target.iterdir()):
    raise SystemExit("Target folder खाली होना चाहिए; live data पर overwrite नहीं किया जाएगा।")
target.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(archive) as z:
    bad = z.testzip()
    if bad:
        raise SystemExit(f"ZIP integrity error: {bad}")
    names = z.namelist()
    expected = "data/regar_shaadi.sqlite3"
    if expected not in names:
        raise SystemExit("Backup में database file नहीं मिली।")
    for name in names:
        item = PurePosixPath(name)
        if item.is_absolute() or ".." in item.parts or not (name.startswith("data/") or name.startswith("uploads/")):
            raise SystemExit(f"Unsafe/unexpected archive path: {name}")
    z.extractall(target)
db = target / "data" / "regar_shaadi.sqlite3"
with sqlite3.connect(db) as c:
    result = c.execute("PRAGMA integrity_check").fetchone()[0]
if result != "ok":
    raise SystemExit(f"SQLite integrity check failed: {result}")
print("Restore drill successful.")
print("Restored files:", target)
print("Database integrity_check:", result)
print("यह test copy है; live database को नहीं बदला गया।")
