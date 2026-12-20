from pathlib import Path
import os
import sqlite3
from datetime import datetime
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")  # Read existing settings; this script never edits .env.
DB = Path(os.environ.get("DB_PATH", str(BASE / "data" / "regar_shaadi.sqlite3"))).resolve()

def add_column(conn, table, column, ddl):
    columns = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    if column not in columns:
        conn.execute(ddl)

def main():
    if not DB.exists():
        print("Database file नहीं मिली:", DB)
        print("पहले जाँचें कि .env में DB_PATH सही है या app पहली बार चलाकर database बनाएं।")
        return 2

    backup_dir = DB.parent / "sql_repair_backups"
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup = backup_dir / f"regar_shaadi_before_sql_repair_{stamp}.sqlite3"

    source = sqlite3.connect(DB, timeout=30)
    try:
        check = source.execute("PRAGMA integrity_check").fetchone()[0]
        if check != "ok":
            print("Database integrity check सफल नहीं हुआ। कोई बदलाव नहीं किया गया।")
            print("SQLite report:", check)
            return 3

        target = sqlite3.connect(backup)
        try:
            source.backup(target)
        finally:
            target.close()

        source.execute("PRAGMA foreign_keys=ON")
        source.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            created_at TEXT NOT NULL
        )""")
        source.execute("""CREATE TABLE IF NOT EXISTS interests(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profile_id INTEGER NOT NULL,
            sender_name TEXT NOT NULL,
            sender_mobile TEXT NOT NULL,
            message TEXT,
            created_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'new'
        )""")
        source.execute("""CREATE TABLE IF NOT EXISTS profiles(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            gender TEXT NOT NULL,
            age INTEGER NOT NULL,
            mobile TEXT NOT NULL,
            email TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TEXT NOT NULL
        )""")

        add_column(source, "profiles", "user_id",
                   "ALTER TABLE profiles ADD COLUMN user_id INTEGER REFERENCES users(id)")
        for col, ddl in [
            ("mother_gotra", "ALTER TABLE profiles ADD COLUMN mother_gotra TEXT"),
            ("father_gotra", "ALTER TABLE profiles ADD COLUMN father_gotra TEXT"),
            ("created_for", "ALTER TABLE profiles ADD COLUMN created_for TEXT NOT NULL DEFAULT 'self'"),
            ("created_by_name", "ALTER TABLE profiles ADD COLUMN created_by_name TEXT"),
            ("creator_consent", "ALTER TABLE profiles ADD COLUMN creator_consent INTEGER NOT NULL DEFAULT 0"),
        ]:
            add_column(source, "profiles", col, ddl)

        for col, ddl in [
            ("sender_user_id", "ALTER TABLE interests ADD COLUMN sender_user_id INTEGER REFERENCES users(id)"),
            ("sender_consent", "ALTER TABLE interests ADD COLUMN sender_consent TEXT NOT NULL DEFAULT 'pending'"),
            ("receiver_consent", "ALTER TABLE interests ADD COLUMN receiver_consent TEXT NOT NULL DEFAULT 'pending'"),
            ("consent_updated_at", "ALTER TABLE interests ADD COLUMN consent_updated_at TEXT"),
            ("sender_profile_id", "ALTER TABLE interests ADD COLUMN sender_profile_id INTEGER REFERENCES profiles(id)"),
            ("receiver_response", "ALTER TABLE interests ADD COLUMN receiver_response TEXT NOT NULL DEFAULT 'pending'"),
            ("receiver_responded_at", "ALTER TABLE interests ADD COLUMN receiver_responded_at TEXT"),
        ]:
            add_column(source, "interests", col, ddl)

        for col, ddl in [
            ("membership_type", "ALTER TABLE users ADD COLUMN membership_type TEXT NOT NULL DEFAULT 'free'"),
            ("premium_started_at", "ALTER TABLE users ADD COLUMN premium_started_at TEXT"),
            ("premium_expires_at", "ALTER TABLE users ADD COLUMN premium_expires_at TEXT"),
        ]:
            add_column(source, "users", col, ddl)

        source.execute("""UPDATE profiles SET user_id=(
            SELECT u.id FROM users u WHERE lower(u.email)=lower(profiles.email) LIMIT 1
        ) WHERE user_id IS NULL""")
        source.execute("""UPDATE interests SET status='admin_approved'
                          WHERE status='approved' AND receiver_response='pending'""")
        source.execute("CREATE INDEX IF NOT EXISTS idx_profiles_user_id ON profiles(user_id)")
        source.execute("CREATE INDEX IF NOT EXISTS idx_interests_sender_user ON interests(sender_user_id)")
        source.commit()

        after = source.execute("PRAGMA integrity_check").fetchone()[0]
        if after != "ok":
            print("Migration के बाद integrity check में समस्या मिली:", after)
            print("पहले बनाया गया backup सुरक्षित है:", backup)
            return 4

        print("SQL schema जाँच और सुरक्षित migration पूरी हुई।")
        print("Backup:", backup)
        print("Database:", DB)
        print("पुराना डेटा delete नहीं किया गया। .env फाइल में कोई बदलाव नहीं हुआ।")
        return 0
    finally:
        source.close()

if __name__ == "__main__":
    raise SystemExit(main())
