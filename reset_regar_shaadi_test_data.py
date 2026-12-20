from pathlib import Path
from datetime import datetime
import os
import sqlite3
import zipfile
import shutil
import sys

BASE = Path(__file__).resolve().parent

def read_env_file(path):
    values = {}
    if not path.exists():
        return values
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip().strip('"').strip("'")
    return values

env = read_env_file(BASE / ".env")
def setting(name, default):
    return Path(os.environ.get(name, env.get(name, str(default)))).expanduser().resolve()

DATA = setting("DATA_DIR", BASE / "data")
UPLOADS = setting("UPLOAD_DIR", BASE / "uploads")
BACKUPS = setting("BACKUP_DIR", BASE / "backups")
DB = setting("DB_PATH", DATA / "regar_shaadi.sqlite3")

print("\nREGAR SHAADI - TEST DATA RESET")
print("Database:", DB)
print("Uploads :", UPLOADS)
print("Backup  :", BACKUPS)

if not DB.exists():
    print("\nERROR: Live database file नहीं मिली। कोई डेटा नहीं बदला गया।")
    print("अपनी वेबसाइट के data folder में regar_shaadi.sqlite3 की मौजूदगी जाँचें।")
    sys.exit(2)

answer = input("\nयह सभी User Profiles, Users, Interests और uploaded profile photos हटाएगा।\n"
               "Admin account, .env और website files सुरक्षित रहेंगे।\n"
               "पहले backup बनेगा। जारी रखने के लिए RESET लिखें: ").strip()
if answer != "RESET":
    print("रद्द किया गया। कोई बदलाव नहीं हुआ।")
    sys.exit(0)

stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
BACKUPS.mkdir(parents=True, exist_ok=True)
backup_zip = BACKUPS / f"RegarShaadi_BEFORE_RESET_{stamp}.zip"
snapshot = BACKUPS / f".regar_shaadi_before_reset_{stamp}.sqlite3"

# Consistent SQLite snapshot using SQLite's backup API.
src = sqlite3.connect(str(DB), timeout=30)
dst = sqlite3.connect(str(snapshot), timeout=30)
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()

# Include current uploaded photos in the backup archive.
with zipfile.ZipFile(backup_zip, "w", zipfile.ZIP_DEFLATED) as z:
    z.write(snapshot, "data/regar_shaadi.sqlite3")
    if UPLOADS.exists():
        for item in UPLOADS.rglob("*"):
            if item.is_file():
                z.write(item, str(Path("uploads") / item.relative_to(UPLOADS)))
snapshot.unlink(missing_ok=True)
print("\nBackup created:", backup_zip)

# Delete member/test data, retaining the Admin account and all schema.
con = sqlite3.connect(str(DB), timeout=30)
try:
    con.execute("PRAGMA foreign_keys=ON")
    existing = {r[0] for r in con.execute(
        "SELECT name FROM sqlite_master WHERE type='table'"
    ).fetchall()}
    for table in (
        "interests",
        "email_verifications",
        "user_email_verifications",
        "profiles",
        "users",
        "login_attempts",
    ):
        if table in existing:
            con.execute(f'DELETE FROM "{table}"')
    if "sqlite_sequence" in existing:
        for table in ("interests", "profiles", "users", "email_verifications", "login_attempts"):
            con.execute("DELETE FROM sqlite_sequence WHERE name=?", (table,))
    con.commit()
    integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
    remaining = {}
    for table in ("profiles", "users", "interests", "admins"):
        if table in existing:
            remaining[table] = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
finally:
    con.close()

# Remove old profile photos after they have been included in the backup.
removed_photos = 0
if UPLOADS.exists():
    for item in UPLOADS.iterdir():
        if item.is_file():
            item.unlink()
            removed_photos += 1
        elif item.is_dir():
            shutil.rmtree(item)
            removed_photos += 1

print("\nRESET COMPLETE")
print("Database integrity:", integrity)
print("Remaining records:", remaining)
print("Upload entries removed:", removed_photos)
print("Backup محفوظ है:", backup_zip)
print("Admin account और .env सुरक्षित रखे गए हैं।")
