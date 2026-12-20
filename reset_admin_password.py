"""
Regar Shaadi - सुरक्षित Admin password reset
इसे app.py वाले उसी folder में रखें और python reset_admin_password.py चलाएँ।
यह केवल admins table का password hash बदलता है; profiles/database records नहीं हटाता।
"""
import os
import sqlite3
import getpass
from pathlib import Path

try:
    from dotenv import load_dotenv
    from werkzeug.security import generate_password_hash
except ImportError as exc:
    raise SystemExit(
        "जरूरी package नहीं मिला। पहले यह चलाएँ: python -m pip install python-dotenv werkzeug"
    ) from exc

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
DATA = Path(os.environ.get("DATA_DIR", str(BASE / "data"))).resolve()
DB = Path(os.environ.get("DB_PATH", str(DATA / "regar_shaadi.sqlite3"))).resolve()

print("\nREGAR SHAADI - ADMIN PASSWORD RESET")
print("Database:", DB)
if not DB.exists():
    raise SystemExit(
        "\nDatabase file नहीं मिली। app.py वाले सही project folder में यह script रखें। "
        "कुछ भी बदला नहीं गया।"
    )

username = input("Admin username [admin]: ").strip() or "admin"
pw1 = getpass.getpass("Naya password (कम-से-कम 12 अक्षर): ")
pw2 = getpass.getpass("Naya password dobara likhen: ")

if len(pw1) < 12:
    raise SystemExit("Password कम-से-कम 12 अक्षरों का होना चाहिए। कुछ नहीं बदला गया।")
if pw1 != pw2:
    raise SystemExit("दोनों password मेल नहीं खाते। कुछ नहीं बदला गया।")

con = sqlite3.connect(DB, timeout=30)
try:
    con.execute("PRAGMA foreign_keys=ON")
    cur = con.execute(
        "UPDATE admins SET password_hash=? WHERE username=?",
        (generate_password_hash(pw1), username),
    )
    if cur.rowcount == 0:
        raise SystemExit(
            f"'{username}' नाम का Admin नहीं मिला। कुछ नहीं बदला गया। "
            "Username सही जाँचें।"
        )
    con.commit()
    print("\nसफलता: Admin password reset हो गया।")
    print("Username:", username)
    print("नया password आपने स्वयं दर्ज किया है; इसे सुरक्षित रखें।")
    print("Profiles और बाकी database records नहीं बदले गए।")
except Exception:
    con.rollback()
    raise
finally:
    con.close()
