import os, sqlite3, shutil, threading, time, zipfile, secrets, logging, hashlib, re, json
import urllib.request, urllib.error
from datetime import datetime, date, timedelta
from pathlib import Path
from functools import wraps
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort, send_from_directory
from flask_wtf.csrf import CSRFProtect
from PIL import Image, UnidentifiedImageError
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / ".env")
DATA = Path(os.environ.get('DATA_DIR', str(BASE / 'data'))).resolve(); DATA.mkdir(parents=True, exist_ok=True)
UPLOADS = Path(os.environ.get('UPLOAD_DIR', str(BASE / 'uploads'))).resolve(); UPLOADS.mkdir(parents=True, exist_ok=True)
BACKUPS = Path(os.environ.get('BACKUP_DIR', str(BASE / 'backups'))).resolve(); BACKUPS.mkdir(parents=True, exist_ok=True)
DB = Path(os.environ.get('DB_PATH', str(DATA / 'regar_shaadi.sqlite3'))).resolve(); DB.parent.mkdir(parents=True, exist_ok=True)
ALLOWED = {'jpg', 'jpeg', 'png', 'webp'}

secret = os.environ.get('SECRET_KEY')
if os.environ.get('FLASK_ENV') == 'production':
    if not secret or len(secret) < 32 or 'replace' in secret.lower() or 'change' in secret.lower():
        raise RuntimeError('Production में कम-से-कम 32 अक्षरों की मजबूत SECRET_KEY सेट करें।')
    admin_password = os.environ.get('ADMIN_PASSWORD', '')
    if len(admin_password) < 14:
        raise RuntimeError('Production में ADMIN_PASSWORD कम-से-कम 14 अक्षरों का सेट करें।')
    if os.environ.get('HTTPS_ONLY') != '1':
        raise RuntimeError('Production में HTTPS_ONLY=1 अनिवार्य है।')
    required_mail = ('RESEND_API_KEY', 'RESEND_FROM')
    if any(not os.environ.get(key) for key in required_mail):
        raise RuntimeError('Production launch से पहले RESEND_API_KEY और RESEND_FROM सेट करें।')
    if os.environ.get('ALLOW_CONSOLE_OTP') == '1':
        raise RuntimeError('Production में ALLOW_CONSOLE_OTP=1 असुरक्षित है; इसे 0 रखें।')
app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config.update(
    SECRET_KEY=secret or 'LOCAL-ONLY-CHANGE-BEFORE-DEPLOY-' + secrets.token_hex(24),
    MAX_CONTENT_LENGTH=4 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.environ.get('HTTPS_ONLY', '0') == '1',
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
)
CSRFProtect(app)


def connect():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA busy_timeout=30000')
    return c


def log_admin_activity(action, target_type=None, target_id=None, details=None):
    """Record important Admin actions without storing passwords, OTPs or secrets."""
    admin_id = session.get('admin_id')
    if not admin_id:
        return
    try:
        with connect() as c:
            c.execute('''INSERT INTO admin_activity_logs
                         (admin_id,action,target_type,target_id,details,ip_address,created_at)
                         VALUES(?,?,?,?,?,?,?)''',
                      (admin_id, str(action)[:80], str(target_type)[:40] if target_type else None,
                       int(target_id) if target_id is not None else None,
                       str(details)[:500] if details else None,
                       (request.remote_addr or 'unknown')[:64],
                       datetime.now().isoformat(timespec='seconds')))
    except Exception:
        app.logger.exception('Admin activity log write failed')


def init_db():
    with connect() as c:
        c.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS profiles(
          id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, gender TEXT NOT NULL,
          age INTEGER NOT NULL, mobile TEXT NOT NULL, email TEXT NOT NULL, city TEXT,
          state TEXT, education TEXT, profession TEXT, gotra TEXT, mother_gotra TEXT, father_gotra TEXT,
          dadi_gotra TEXT, nani_gotra TEXT, about TEXT, photo TEXT,
          status TEXT NOT NULL DEFAULT 'pending', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS interests(
          id INTEGER PRIMARY KEY AUTOINCREMENT, profile_id INTEGER NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
          sender_name TEXT NOT NULL, sender_mobile TEXT NOT NULL, message TEXT,
          created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new');
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          email TEXT UNIQUE NOT NULL,
          created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS user_email_verifications(
          email TEXT PRIMARY KEY, code_hash TEXT NOT NULL,
          expires_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS user_otp_rate_limits(
          rate_key TEXT PRIMARY KEY,
          window_started_at TEXT NOT NULL,
          request_count INTEGER NOT NULL DEFAULT 0,
          last_sent_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS admins(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
          email TEXT);
        CREATE TABLE IF NOT EXISTS admin_password_resets(
          admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
          code_hash TEXT NOT NULL, expires_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          requested_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS email_verifications(
          profile_id INTEGER PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
          code_hash TEXT NOT NULL, expires_at TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS login_attempts(
          id INTEGER PRIMARY KEY AUTOINCREMENT, ip TEXT NOT NULL, attempted_at TEXT NOT NULL, success INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS premium_payments(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id),
          amount_paise INTEGER NOT NULL CHECK(amount_paise > 0),
          paid_at TEXT NOT NULL,
          method TEXT NOT NULL,
          reference TEXT,
          note TEXT,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS complaints(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          subject TEXT NOT NULL,
          message TEXT NOT NULL,
          status TEXT NOT NULL DEFAULT 'open',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_complaints_user_id ON complaints(user_id);
        CREATE INDEX IF NOT EXISTS idx_complaints_status ON complaints(status);
        CREATE TABLE IF NOT EXISTS admin_activity_logs(
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          admin_id INTEGER,
          action TEXT NOT NULL,
          target_type TEXT,
          target_id INTEGER,
          details TEXT,
          ip_address TEXT,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_admin_activity_created_at ON admin_activity_logs(created_at);
        CREATE INDEX IF NOT EXISTS idx_admin_activity_admin_id ON admin_activity_logs(admin_id);
        CREATE INDEX IF NOT EXISTS idx_premium_payments_paid_at ON premium_payments(paid_at);
        CREATE INDEX IF NOT EXISTS idx_premium_payments_user_id ON premium_payments(user_id);
        ''')
        # Safe additive migration: existing profile data is retained.
        profile_columns = {row['name'] for row in c.execute('PRAGMA table_info(profiles)').fetchall()}
        if 'user_id' not in profile_columns:
            c.execute('ALTER TABLE profiles ADD COLUMN user_id INTEGER REFERENCES users(id)')
        if 'verification_count' not in profile_columns:
            c.execute('ALTER TABLE profiles ADD COLUMN verification_count INTEGER NOT NULL DEFAULT 0')
        # Existing already-approved profiles count as previously verified.
        c.execute("UPDATE profiles SET verification_count=1 WHERE status IN ('approved','verified') AND verification_count=0")
        if 'mother_gotra' not in profile_columns:
            c.execute('ALTER TABLE profiles ADD COLUMN mother_gotra TEXT')
        if 'father_gotra' not in profile_columns:
            c.execute('ALTER TABLE profiles ADD COLUMN father_gotra TEXT')
        # Additive migration: link new interests to the logged-in sender account.
        # Existing interest rows are preserved with sender_user_id=NULL.
        interest_columns = {row['name'] for row in c.execute('PRAGMA table_info(interests)').fetchall()}
        if 'sender_user_id' not in interest_columns:
            c.execute('ALTER TABLE interests ADD COLUMN sender_user_id INTEGER REFERENCES users(id)')
        interest_columns = {row['name'] for row in c.execute('PRAGMA table_info(interests)').fetchall()}
        if 'sender_consent' not in interest_columns:
            c.execute("ALTER TABLE interests ADD COLUMN sender_consent TEXT NOT NULL DEFAULT 'pending'")
        if 'receiver_consent' not in interest_columns:
            c.execute("ALTER TABLE interests ADD COLUMN receiver_consent TEXT NOT NULL DEFAULT 'pending'")
        if 'consent_updated_at' not in interest_columns:
            c.execute('ALTER TABLE interests ADD COLUMN consent_updated_at TEXT')
        # Additive schema updates for family profiles, consent workflow and membership.
        profile_columns = {row['name'] for row in c.execute('PRAGMA table_info(profiles)').fetchall()}
        for col, ddl in (
            ('created_for', "ALTER TABLE profiles ADD COLUMN created_for TEXT NOT NULL DEFAULT 'self'"),
            ('created_by_name', "ALTER TABLE profiles ADD COLUMN created_by_name TEXT"),
            ('creator_consent', "ALTER TABLE profiles ADD COLUMN creator_consent INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in profile_columns:
                c.execute(ddl)

        interest_columns = {row['name'] for row in c.execute('PRAGMA table_info(interests)').fetchall()}
        for col, ddl in (
            ('sender_profile_id', 'ALTER TABLE interests ADD COLUMN sender_profile_id INTEGER REFERENCES profiles(id)'),
            ('receiver_response', "ALTER TABLE interests ADD COLUMN receiver_response TEXT NOT NULL DEFAULT 'pending'"),
            ('receiver_responded_at', 'ALTER TABLE interests ADD COLUMN receiver_responded_at TEXT'),
        ):
            if col not in interest_columns:
                c.execute(ddl)
        # Old "approved" meant Admin-approved in the previous workflow.
        c.execute("UPDATE interests SET status='admin_approved' WHERE status='approved' AND receiver_response='pending'")

        user_columns = {row['name'] for row in c.execute('PRAGMA table_info(users)').fetchall()}
        for col, ddl in (
            ('membership_type', "ALTER TABLE users ADD COLUMN membership_type TEXT NOT NULL DEFAULT 'free'"),
            ('premium_started_at', 'ALTER TABLE users ADD COLUMN premium_started_at TEXT'),
            ('premium_expires_at', 'ALTER TABLE users ADD COLUMN premium_expires_at TEXT'),
        ):
            if col not in user_columns:
                c.execute(ddl)
        c.execute('UPDATE profiles SET user_id=(SELECT u.id FROM users u WHERE lower(u.email)=lower(profiles.email) LIMIT 1) WHERE user_id IS NULL')
        c.execute('CREATE INDEX IF NOT EXISTS idx_profiles_user_id ON profiles(user_id)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_interests_sender_user ON interests(sender_user_id)')

        # Safe additive migration for older complaint tables.
        # Older databases may already have complaints but not the updated_at column.
        complaint_columns = {row['name'] for row in c.execute('PRAGMA table_info(complaints)').fetchall()}
        if 'updated_at' not in complaint_columns:
            c.execute('ALTER TABLE complaints ADD COLUMN updated_at TEXT')
        if 'created_at' in complaint_columns or 'created_at' in {
            row['name'] for row in c.execute('PRAGMA table_info(complaints)').fetchall()
        }:
            c.execute("UPDATE complaints SET updated_at=created_at WHERE updated_at IS NULL OR trim(updated_at)=''")
        else:
            c.execute("UPDATE complaints SET updated_at=? WHERE updated_at IS NULL OR trim(updated_at)=''",
                      (datetime.now().isoformat(timespec='seconds'),))

        admin_columns = {row['name'] for row in c.execute('PRAGMA table_info(admins)').fetchall()}
        if 'email' not in admin_columns:
            c.execute('ALTER TABLE admins ADD COLUMN email TEXT')
        if not c.execute('SELECT 1 FROM admins LIMIT 1').fetchone():
            username = os.environ.get('ADMIN_USERNAME', 'admin')
            password = os.environ.get('ADMIN_PASSWORD') or secrets.token_urlsafe(18)
            c.execute('INSERT INTO admins(username,password_hash,email) VALUES(?,?,?)',
                      (username, generate_password_hash(password), os.environ.get('ADMIN_EMAIL', '').strip().lower() or None))
            if not os.environ.get('ADMIN_PASSWORD'):
                print('\nपहला Admin लॉगिन (इसे सुरक्षित लिख लें):')
                print('यूज़रनेम:', username)
                print('पासवर्ड:', password, '\n')
        elif os.environ.get('ADMIN_EMAIL'):
            c.execute("UPDATE admins SET email=? WHERE email IS NULL OR trim(email)=''",
                      (os.environ['ADMIN_EMAIL'].strip().lower(),))


def send_resend_email(to_email, subject, body):
    """Send an email through the Resend HTTP API without an extra dependency."""
    api_key = os.environ.get('RESEND_API_KEY', '').strip()
    from_email = os.environ.get('RESEND_FROM', '').strip()
    if not api_key:
        raise RuntimeError('RESEND_API_KEY उपलब्ध नहीं है।')
    if not from_email:
        raise RuntimeError('RESEND_FROM उपलब्ध नहीं है।')

    payload = json.dumps({
        'from': from_email,
        'to': [to_email],
        'subject': subject,
        'text': body,
    }).encode('utf-8')
    req = urllib.request.Request(
        'https://api.resend.com/emails',
        data=payload,
        headers={
            'Authorization': f'Bearer {api_key}',
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            # Identify this as a normal API client, not a browser signature.
            'User-Agent': 'RegarShaadi/1.0 (Resend API client)',
        },
        method='POST',
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as response:
            result = json.loads(response.read().decode('utf-8') or '{}')
            app.logger.info('Resend email accepted (id=%s)', result.get('id', 'unknown'))
            return result
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode('utf-8', errors='replace')[:1000]
        app.logger.error('Resend API returned HTTP %s: %s', exc.code, detail)
        raise RuntimeError(f'Resend API ने HTTP {exc.code} लौटाया।') from exc
    except urllib.error.URLError as exc:
        app.logger.error('Resend connection failed: %s', exc.reason)
        raise RuntimeError('Resend API से कनेक्शन नहीं हो सका।') from exc


def send_email_otp(to_email, code):
    if not os.environ.get('RESEND_API_KEY') and os.environ.get('ALLOW_CONSOLE_OTP') == '1' and os.environ.get('FLASK_ENV') != 'production':
        app.logger.warning('LOCAL TEST OTP for %s: %s', to_email, code)
        return
    body = (
        f'आपका Regar Shaadi सत्यापन कोड {code} है। यह 10 मिनट तक मान्य है। '
        'यदि आपने अनुरोध नहीं किया है, तो इस ईमेल को अनदेखा करें।'
    )
    send_resend_email(to_email, 'Regar Shaadi - Email verification code', body)


def send_profile_status_email(to_email, name, reverified=False):
    """Send a profile approval or re-verification notice through Resend."""
    if reverified:
        subject = 'Regar Shaadi - Your Profile Has Been Re-Verified'
        body = (
            f'नमस्कार {name},\n\nआपकी Regar Shaadi प्रोफाइल में किए गए बदलावों की Admin ने जाँच कर ली है। '
            'आपकी प्रोफाइल दोबारा Verify कर दी गई है। अब आपकी स्वीकृत जानकारी वेबसाइट पर दिखाई देगी।\n\n'
            'Regar Shaadi टीम'
        )
    else:
        subject = 'Welcome to Regar Shaadi - Your Profile Is Verified'
        body = (
            f'नमस्कार {name},\n\nRegar Shaadi में आपका स्वागत है! आपकी प्रोफाइल Admin द्वारा Verify कर दी गई है। '
            'अब आप वेबसाइट की उपलब्ध सुविधाओं का उपयोग कर सकते हैं। अपनी लॉगिन जानकारी सुरक्षित रखें।\n\n'
            'Regar Shaadi टीम'
        )
    send_resend_email(to_email, subject, body)


def backup_once():
    if not DB.exists():
        return None
    stamp = datetime.now().strftime('%Y-%m-%d_%H-%M-%S')
    dest = BACKUPS / f'RegarShaadi_backup_{stamp}.zip'
    snapshot = DATA / f'.backup_snapshot_{stamp}.sqlite3'
    source = None
    target = None
    try:
        # Explicitly close BOTH SQLite connections before Windows removes the snapshot.
        source = sqlite3.connect(DB, timeout=30)
        target = sqlite3.connect(snapshot, timeout=30)
        source.backup(target)
        target.close()
        target = None
        source.close()
        source = None

        temp_dest = dest.with_suffix('.tmp')
        with zipfile.ZipFile(temp_dest, 'w', zipfile.ZIP_DEFLATED) as z:
            z.write(snapshot, 'data/regar_shaadi.sqlite3')
            for p in UPLOADS.rglob('*'):
                if p.is_file():
                    z.write(p, str(Path('uploads') / p.relative_to(UPLOADS)))
        temp_dest.replace(dest)
    finally:
        if target is not None:
            target.close()
        if source is not None:
            source.close()
        # At this point all SQLite handles are closed, so Windows can delete the file.
        snapshot.unlink(missing_ok=True)
    old = sorted(BACKUPS.glob('RegarShaadi_backup_*.zip'), key=lambda p: p.stat().st_mtime, reverse=True)
    for p in old[30:]:
        p.unlink(missing_ok=True)
    return dest


def backup_loop():
    while True:
        try:
            today = date.today().isoformat()
            marker = BACKUPS / '.last_backup'
            if not marker.exists() or marker.read_text().strip() != today:
                made = backup_once()
                if made:
                    marker.write_text(today)
                    app.logger.info('Automatic backup created: %s', made.name)
        except Exception:
            app.logger.exception('Automatic backup failed')
        time.sleep(900)


init_db()
if os.environ.get('RUN_BACKUP_SCHEDULER', '1') == '1':
    threading.Thread(target=backup_loop, daemon=True, name='daily-backup').start()


def admin_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get('admin_id'):
            return redirect(url_for('admin_login'))
        return fn(*a, **kw)
    return wrapper


def allowed_file(file):
    if not file or not file.filename or '.' not in file.filename:
        return False
    ext = file.filename.rsplit('.', 1)[1].lower()
    if ext not in ALLOWED:
        return False
    try:
        file.stream.seek(0)
        img = Image.open(file.stream)
        img.verify()
        file.stream.seek(0)
        return img.format in {'JPEG', 'PNG', 'WEBP'}
    except (UnidentifiedImageError, OSError):
        return False


@app.after_request
def security_headers(resp):
    resp.headers['X-Content-Type-Options'] = 'nosniff'
    resp.headers['X-Frame-Options'] = 'DENY'
    resp.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
    resp.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
    resp.headers['Content-Security-Policy'] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
    if request.is_secure:
        resp.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
    return resp


@app.route('/set-language/<language>')
def set_language(language):
    if language not in ('hi', 'en'):
        abort(404)
    session['language'] = language
    # Keep the selected language in the browser's signed session cookie.
    # This avoids losing the choice when the browser session is refreshed.
    session.permanent = True
    # Return only to a local path; never redirect to an external website.
    target = request.referrer or url_for('home')
    from urllib.parse import urlparse
    parsed = urlparse(target)
    if parsed.netloc and parsed.netloc != request.host:
        target = url_for('home')
    elif parsed.scheme and parsed.netloc != request.host:
        target = url_for('home')
    elif parsed.netloc:
        target = (parsed.path or '/') + (('?' + parsed.query) if parsed.query else '')
    return redirect(target)


@app.context_processor
def inject_language():
    return {'current_language': session.get('language', 'hi')}


@app.route('/')
def home():
    q = request.args.get('q', '').strip()[:80]
    gender = request.args.get('gender', '')
    sql = "SELECT id,name,gender,age,city,state,education,profession,gotra,photo,created_at FROM profiles WHERE status IN ('approved','verified')"
    args = []
    if q:
        sql += ' AND (city LIKE ? OR state LIKE ? OR education LIKE ? OR profession LIKE ?)'
        args += [f'%{q}%'] * 4
    if gender in ('bride', 'groom'):
        sql += ' AND gender=?'; args.append(gender)
    sql += ' ORDER BY created_at DESC LIMIT 60'
    with connect() as c:
        profiles = c.execute(sql, args).fetchall()
    return render_template('index.html', profiles=profiles, q=q, gender=gender)


def _user_otp_rate_limit(email):
    """Limit OTP sends to 3 per 15 minutes per email and per client IP."""
    now = datetime.now()
    ip = request.remote_addr or 'unknown'
    # Store a one-way key rather than the raw email/IP in the rate-limit table.
    pepper = app.config['SECRET_KEY'].encode('utf-8')
    email_key = hashlib.sha256(pepper + b'|email|' + email.encode('utf-8')).hexdigest()
    ip_key = hashlib.sha256(pepper + b'|ip|' + ip.encode('utf-8')).hexdigest()
    keys = (email_key, ip_key)
    with connect() as c:
        for key in keys:
            row = c.execute(
                'SELECT window_started_at,request_count,last_sent_at FROM user_otp_rate_limits WHERE rate_key=?',
                (key,)
            ).fetchone()
            if row:
                started = datetime.fromisoformat(row['window_started_at'])
                last_sent = datetime.fromisoformat(row['last_sent_at'])
                if now - started < timedelta(minutes=15):
                    if int(row['request_count']) >= 3:
                        return False, 'इस ईमेल या नेटवर्क से 15 मिनट में अधिकतम 3 OTP भेजे जा सकते हैं। कृपया 15 मिनट बाद प्रयास करें।'
                    if now - last_sent < timedelta(seconds=60):
                        return False, 'सुरक्षा के लिए OTP दोबारा भेजने से पहले 60 सेकंड प्रतीक्षा करें।'
        for key in keys:
            row = c.execute(
                'SELECT window_started_at,request_count FROM user_otp_rate_limits WHERE rate_key=?',
                (key,)
            ).fetchone()
            if row and now - datetime.fromisoformat(row['window_started_at']) < timedelta(minutes=15):
                c.execute(
                    'UPDATE user_otp_rate_limits SET request_count=request_count+1,last_sent_at=? WHERE rate_key=?',
                    (now.isoformat(), key)
                )
            else:
                c.execute(
                    '''INSERT INTO user_otp_rate_limits(rate_key,window_started_at,request_count,last_sent_at)
                       VALUES(?,?,1,?)
                       ON CONFLICT(rate_key) DO UPDATE SET
                       window_started_at=excluded.window_started_at,
                       request_count=1,last_sent_at=excluded.last_sent_at''',
                    (key, now.isoformat(), now.isoformat())
                )
        # Keep the small rate-limit table bounded.
        cutoff = (now - timedelta(days=2)).isoformat()
        c.execute('DELETE FROM user_otp_rate_limits WHERE last_sent_at < ?', (cutoff,))
    return True, ''


@app.route('/login', methods=['GET', 'POST'])
def user_login():
    if session.get('user_id'):
        return redirect(url_for('user_dashboard'))
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        if len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
            flash('कृपया सही ईमेल ID दर्ज करें।', 'error')
            return redirect(url_for('user_login'))

        allowed, limit_message = _user_otp_rate_limit(email)
        if not allowed:
            flash(limit_message, 'error')
            return redirect(url_for('user_login'))

        code = f'{secrets.randbelow(1000000):06d}'
        try:
            with connect() as c:
                c.execute('''INSERT INTO user_email_verifications(email,code_hash,expires_at,attempts)
                    VALUES(?,?,?,0)
                    ON CONFLICT(email) DO UPDATE SET code_hash=excluded.code_hash,
                    expires_at=excluded.expires_at, attempts=0''',
                    (email, generate_password_hash(code),
                     (datetime.now() + timedelta(minutes=10)).isoformat()))
            send_email_otp(email, code)
            session['pending_login_email'] = email
            flash('आपके ईमेल पर 6 अंकों का OTP भेजा गया है।', 'success')
            return redirect(url_for('verify_login'))
        except Exception:
            app.logger.exception('User login OTP delivery failed')
            with connect() as c:
                c.execute('DELETE FROM user_email_verifications WHERE email=?', (email,))
            flash('ईमेल OTP नहीं भेजा जा सका। Resend API Key और Sender Email जाँचें या बाद में प्रयास करें।', 'error')
    return render_template('login.html')


@app.route('/verify-login', methods=['GET', 'POST'])
def verify_login():
    email = session.get('pending_login_email')
    if not email:
        flash('पहले ईमेल ID से OTP मँगाएँ।', 'error')
        return redirect(url_for('user_login'))
    if request.method == 'POST':
        code = request.form.get('otp', '').strip()
        with connect() as c:
            row = c.execute('SELECT * FROM user_email_verifications WHERE email=?', (email,)).fetchone()
            if not row or datetime.fromisoformat(row['expires_at']) < datetime.now() or row['attempts'] >= 5:
                c.execute('DELETE FROM user_email_verifications WHERE email=?', (email,))
                session.pop('pending_login_email', None)
                flash('OTP की अवधि समाप्त हो गई है या प्रयासों की सीमा पूरी हो गई है। कृपया दोबारा लॉगिन करें।', 'error')
                return redirect(url_for('user_login'))
            if not re.fullmatch(r'[0-9]{6}', code) or not check_password_hash(row['code_hash'], code):
                c.execute('UPDATE user_email_verifications SET attempts=attempts+1 WHERE email=?', (email,))
                flash('OTP गलत है। कृपया फिर से जाँचें।', 'error')
                return redirect(url_for('verify_login'))
            c.execute('DELETE FROM user_email_verifications WHERE email=?', (email,))
            c.execute('INSERT OR IGNORE INTO users(email,created_at) VALUES(?,?)',
                      (email, datetime.now().isoformat(timespec='seconds')))
            user = c.execute('SELECT id FROM users WHERE email=?', (email,)).fetchone()
            # Link any existing profile with the now-verified email.
            c.execute('UPDATE profiles SET user_id=? WHERE lower(email)=? AND user_id IS NULL',
                      (user['id'], email))
        session.clear()
        session['user_id'] = user['id']
        session['user_email'] = email
        session.permanent = True
        return redirect(url_for('user_dashboard'))
    return render_template('verify_login.html', email=email)


def user_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get('user_id'):
            flash('पहले ईमेल ID से लॉगिन करें।', 'error')
            return redirect(url_for('user_login'))
        return fn(*a, **kw)
    return wrapper


@app.route('/register', methods=['GET', 'POST'])
@user_required
def register():
    user_id = session['user_id']
    email = session['user_email']
    if request.method == 'POST':
        f = request.form
        try:
            age = int(f.get('age', '0'))
        except ValueError:
            age = 0
        created_for = f.get('created_for', 'self').strip().lower()
        allowed_for = {'self','father','mother','sister','brother','son','daughter','relative'}
        mobile = f.get('mobile', '').strip()
        if (not f.get('name','').strip() or age < 18 or age > 100 or
            f.get('gender') not in ('bride','groom') or created_for not in allowed_for or
            len(''.join(x for x in mobile if x.isdigit())) < 10 or
            f.get('consent') != 'on' or f.get('creator_consent') != 'on'):
            flash('कृपया सही जानकारी, 18 वर्ष या अधिक आयु और प्रोफाइल की अनुमति की पुष्टि करें।', 'error')
            return redirect(url_for('register'))

        photo = ''
        uploaded = request.files.get('photo')
        if uploaded and uploaded.filename:
            if not allowed_file(uploaded):
                flash('फोटो JPG, PNG या WEBP होनी चाहिए और अधिकतम 4 MB हो।', 'error')
                return redirect(url_for('register'))
            ext = uploaded.filename.rsplit('.', 1)[1].lower()
            photo = f'{secrets.token_hex(16)}.{ext}'
            uploaded.save(UPLOADS / photo)
        try:
            with connect() as c:
                c.execute('''INSERT INTO profiles
                    (user_id,name,gender,age,mobile,email,city,state,education,profession,gotra,
                     father_gotra,mother_gotra,dadi_gotra,nani_gotra,about,photo,status,created_at,
                     created_for,created_by_name,creator_consent)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
                    user_id, f['name'].strip(), f['gender'], age, mobile, email,
                    f.get('city','').strip(), f.get('state','').strip(),
                    f.get('education','').strip(), f.get('profession','').strip(),
                    f.get('gotra','').strip(), f.get('father_gotra','').strip(),
                    f.get('mother_gotra','').strip(), f.get('dadi_gotra','').strip(), f.get('nani_gotra','').strip(),
                    f.get('about','').strip()[:1000], photo, 'pending',
                    datetime.now().isoformat(timespec='seconds'),
                    created_for, f.get('created_by_name','').strip()[:100], 1
                ))
                new_id=c.execute('SELECT last_insert_rowid()').fetchone()[0]
            session['active_profile_id']=new_id
            flash('प्रोफाइल Admin की मंजूरी के लिए भेज दी गई है।', 'success')
            return redirect(url_for('user_dashboard'))
        except Exception:
            app.logger.exception('Profile creation failed')
            if photo:
                (UPLOADS / photo).unlink(missing_ok=True)
            flash('प्रोफाइल सेव नहीं हो सकी। कृपया दोबारा प्रयास करें।', 'error')
            return redirect(url_for('register'))
    return render_template('register.html', email=email)


def _user_profiles(user_id):
    with connect() as c:
        return c.execute('SELECT * FROM profiles WHERE user_id=? ORDER BY created_at DESC,id DESC',
                         (user_id,)).fetchall()


def _active_profile(user_id):
    rows = _user_profiles(user_id)
    chosen = session.get('active_profile_id')
    for row in rows:
        if row['id'] == chosen:
            return row
    if rows:
        session['active_profile_id'] = rows[0]['id']
        return rows[0]
    session.pop('active_profile_id', None)
    return None


@app.route('/user/profile/<int:pid>/select', methods=['POST'])
@user_required
def select_profile(pid):
    with connect() as c:
        row=c.execute('SELECT id FROM profiles WHERE id=? AND user_id=?',(pid,session['user_id'])).fetchone()
    if not row:
        abort(404)
    session['active_profile_id']=pid
    flash('सक्रिय प्रोफाइल बदल दी गई है।','success')
    return redirect(url_for('user_dashboard'))


@app.route('/user/dashboard')
@user_required
def user_dashboard():
    profiles=_user_profiles(session['user_id'])
    profile=_active_profile(session['user_id'])
    ids=[p['id'] for p in profiles]
    with connect() as c:
        received=[]
        if ids:
            marks=','.join('?' for _ in ids)
            received=c.execute(f'''
                SELECT i.id,i.sender_name,i.message,i.created_at,i.status,i.receiver_response,
                       rp.name AS receiver_profile_name, sp.name AS sender_profile_name,
                       CASE WHEN i.status='accepted' AND i.receiver_response='accepted'
                            THEN i.sender_mobile ELSE NULL END AS contact_mobile
                FROM interests i JOIN profiles rp ON rp.id=i.profile_id
                LEFT JOIN profiles sp ON sp.id=i.sender_profile_id
                WHERE i.profile_id IN ({marks}) ORDER BY i.created_at DESC
            ''',ids).fetchall()
        sent=c.execute('''
            SELECT i.id,i.message,i.created_at,i.status,i.receiver_response,
                   p.name AS target_name,
                   CASE WHEN i.status IN ('admin_approved','accepted') THEN p.mobile ELSE NULL END AS contact_mobile
            FROM interests i JOIN profiles p ON p.id=i.profile_id
            WHERE i.sender_user_id=? ORDER BY i.created_at DESC
        ''',(session['user_id'],)).fetchall()
        account=c.execute('SELECT * FROM users WHERE id=?',(session['user_id'],)).fetchone()
        usage=_interest_usage(c,session['user_id'],account)
        complaints=c.execute('''SELECT id,subject,message,status,created_at,updated_at
                                FROM complaints WHERE user_id=? ORDER BY created_at DESC LIMIT 20''',
                             (session['user_id'],)).fetchall()
    return render_template('user_dashboard.html',profile=profile,profiles=profiles,
                           received_interests=received,sent_interests=sent,account=account,
                           usage=usage,complaints=complaints)


def _interest_usage(c, user_id, user_row):
    now=datetime.now()
    premium=bool(user_row and user_row['membership_type']=='premium' and user_row['premium_expires_at']
                 and datetime.fromisoformat(user_row['premium_expires_at'])>now)
    if user_row and user_row['membership_type']=='premium' and not premium:
        return {'type':'expired','total_used':0,'total_limit':30,'monthly_used':0,
                'monthly_limit':15,'can_send':False}
    if premium:
        month_start=date(now.year,now.month,1).isoformat()
        month_floor=max(month_start,(user_row['premium_started_at'] or month_start)[:10])
        monthly=c.execute('SELECT COUNT(*) FROM interests WHERE sender_user_id=? AND substr(created_at,1,10)>=?',
                          (user_id,month_floor)).fetchone()[0]
        total=c.execute('SELECT COUNT(*) FROM interests WHERE sender_user_id=? AND created_at>=?',
                        (user_id,user_row['premium_started_at'] or now.isoformat())).fetchone()[0]
        return {'type':'premium','total_used':total,'total_limit':30,'monthly_used':monthly,
                'monthly_limit':15,'can_send':total<30 and monthly<15}
    total=c.execute('SELECT COUNT(*) FROM interests WHERE sender_user_id=?',(user_id,)).fetchone()[0]
    return {'type':'free','total_used':total,'total_limit':3,'monthly_used':None,
            'monthly_limit':None,'can_send':total<3}


@app.route('/search-profiles')
@user_required
def search_profiles():
    q = request.args.get('q', '').strip()[:80]
    gender = request.args.get('gender', '').strip()
    state = request.args.get('state', '').strip()[:80]
    min_age_raw = request.args.get('min_age', '').strip()
    max_age_raw = request.args.get('max_age', '').strip()
    try:
        min_age = max(18, min(100, int(min_age_raw))) if min_age_raw else None
    except ValueError:
        min_age = None
    try:
        max_age = max(18, min(100, int(max_age_raw))) if max_age_raw else None
    except ValueError:
        max_age = None

    sql = """SELECT id,name,gender,age,city,state,education,profession,gotra,photo,created_for
             FROM profiles
             WHERE status IN ('approved','verified')
               AND (user_id IS NULL OR user_id != ?)"""
    args = [session['user_id']]
    if gender in ('bride', 'groom'):
        sql += ' AND gender=?'
        args.append(gender)
    if min_age is not None:
        sql += ' AND age>=?'
        args.append(min_age)
    if max_age is not None:
        sql += ' AND age<=?'
        args.append(max_age)
    if state:
        sql += ' AND state LIKE ?'
        args.append(f'%{state}%')
    if q:
        sql += ' AND (name LIKE ? OR city LIKE ? OR state LIKE ? OR education LIKE ? OR profession LIKE ? OR gotra LIKE ?)'
        args.extend([f'%{q}%'] * 6)
    sql += ' ORDER BY created_at DESC LIMIT 100'
    with connect() as c:
        profiles = c.execute(sql, args).fetchall()
        own_profile = _active_profile(session['user_id'])
        account = c.execute('SELECT * FROM users WHERE id=?',(session['user_id'],)).fetchone()
        usage = _interest_usage(c,session['user_id'],account)
    can_send_interest = bool(own_profile and own_profile['status'] in ('approved','verified') and usage['can_send'])
    return render_template('search_profiles.html',profiles=profiles,q=q,gender=gender,state=state,
                           min_age=min_age_raw,max_age=max_age_raw,can_send_interest=can_send_interest,
                           active_profile=own_profile,usage=usage)


@app.route('/profile/<int:pid>')
@user_required
def profile_details(pid):
    """Show an approved/verified public profile without exposing private contact details."""
    with connect() as c:
        profile = c.execute(
            """SELECT id,name,gender,age,city,state,education,profession,gotra,
                      father_gotra,mother_gotra,dadi_gotra,nani_gotra,about,photo,
                      created_for,status
               FROM profiles
               WHERE id=? AND status IN ('approved','verified')
                 AND (user_id IS NULL OR user_id != ?)""",
            (pid, session['user_id'])
        ).fetchone()
        if not profile:
            abort(404)
        own_profile = _active_profile(session['user_id'])
        account = c.execute('SELECT * FROM users WHERE id=?', (session['user_id'],)).fetchone()
        usage = _interest_usage(c, session['user_id'], account)
    can_send_interest = bool(
        own_profile and own_profile['status'] in ('approved', 'verified')
        and usage['can_send']
    )
    return render_template(
        'profile_details.html', profile=profile,
        can_send_interest=can_send_interest, usage=usage
    )



@app.route('/user/profile/edit', defaults={'pid': None}, methods=['GET', 'POST'])
@app.route('/user/profile/<int:pid>/edit', methods=['GET', 'POST'])
@user_required
def edit_profile(pid):
    user_id = session['user_id']
    email = session['user_email']
    if pid is None:
        pid=session.get('active_profile_id')
    with connect() as c:
        profile = c.execute('SELECT * FROM profiles WHERE id=? AND user_id=?',(pid,user_id)).fetchone() if pid else None
    if not profile:
        flash('पहले अपनी प्रोफाइल बनाएँ।', 'error')
        return redirect(url_for('register'))

    if request.method == 'POST':
        f = request.form
        try:
            age = int(f.get('age', '0'))
        except ValueError:
            age = 0
        mobile = f.get('mobile', '').strip()
        if (not f.get('name', '').strip() or age < 18 or age > 100 or
                f.get('gender') not in ('bride', 'groom') or
                len(''.join(x for x in mobile if x.isdigit())) < 10):
            flash('कृपया सही जानकारी और 18 वर्ष या अधिक आयु भरें।', 'error')
            return redirect(url_for('edit_profile'))

        photo_name = profile['photo'] or ''
        new_photo = ''
        uploaded = request.files.get('photo')
        if uploaded and uploaded.filename:
            if not allowed_file(uploaded):
                flash('फोटो JPG, PNG या WEBP होनी चाहिए और अधिकतम 4 MB हो।', 'error')
                return redirect(url_for('edit_profile'))
            ext = uploaded.filename.rsplit('.', 1)[1].lower()
            new_photo = f'{secrets.token_hex(16)}.{ext}'
            uploaded.save(UPLOADS / new_photo)
            photo_name = new_photo

        try:
            with connect() as c:
                c.execute('''UPDATE profiles SET
                    user_id=?, name=?, gender=?, age=?, mobile=?, city=?, state=?, education=?,
                    profession=?, gotra=?, father_gotra=?, mother_gotra=?, dadi_gotra=?, nani_gotra=?,
                    about=?, photo=?, status='pending'
                    WHERE id=? AND user_id=?''', (
                    user_id, f['name'].strip(), f['gender'], age, mobile,
                    f.get('city', '').strip(), f.get('state', '').strip(),
                    f.get('education', '').strip(), f.get('profession', '').strip(),
                    f.get('gotra', '').strip(), f.get('father_gotra', '').strip(),
                    f.get('mother_gotra', '').strip(), f.get('dadi_gotra', '').strip(),
                    f.get('nani_gotra', '').strip(),
                    f.get('about', '').strip()[:1000], photo_name, profile['id'], user_id
                ))
            if new_photo and profile['photo']:
                (UPLOADS / profile['photo']).unlink(missing_ok=True)
            flash('आपकी प्रोफाइल अपडेट हो गई है। बदलाव Admin की मंजूरी के बाद सार्वजनिक होंगे।', 'success')
            return redirect(url_for('user_dashboard'))
        except Exception:
            app.logger.exception('Profile update failed')
            if new_photo:
                (UPLOADS / new_photo).unlink(missing_ok=True)
            flash('प्रोफाइल अपडेट नहीं हो सकी। कृपया दोबारा प्रयास करें।', 'error')
            return redirect(url_for('edit_profile'))

    return render_template('edit_profile.html', profile=profile, email=email)


@app.route('/user/logout', methods=['POST'])
@user_required
def user_logout():
    session.clear()
    flash('आप सफलतापूर्वक लॉगआउट हो गए हैं।', 'success')
    return redirect(url_for('user_login'))


@app.route('/interest/<int:pid>', methods=['POST'])
@user_required
def interest(pid):
    message=request.form.get('message','').strip()[:1000]
    sender=_active_profile(session['user_id'])
    if not sender or sender['status'] not in ('approved','verified'):
        flash('पहले अपनी सक्रिय प्रोफाइल को Admin से Approved करवाएँ।','error')
        return redirect(url_for('user_dashboard'))
    with connect() as c:
        account=c.execute('SELECT * FROM users WHERE id=?',(session['user_id'],)).fetchone()
        usage=_interest_usage(c,session['user_id'],account)
        if not usage['can_send']:
            flash('आपकी Interest सीमा पूरी हो गई है या Premium अवधि समाप्त हो गई है। आगे Interest भेजने के लिए Premium नवीनीकृत करें।','warning')
            return redirect(url_for('search_profiles'))
        target=c.execute("SELECT * FROM profiles WHERE id=? AND status IN ('approved','verified')",(pid,)).fetchone()
        if not target:
            abort(404)
        if target['user_id']==session['user_id']:
            flash('आप अपने ही परिवार की प्रोफाइल पर Interest नहीं भेज सकते।','error')
            return redirect(url_for('search_profiles'))
        existing=c.execute('SELECT id FROM interests WHERE profile_id=? AND sender_profile_id=? AND status NOT IN (\'rejected\') LIMIT 1',(pid,sender['id'])).fetchone()
        if existing:
            flash('इस प्रोफाइल पर पहले ही Interest भेजी जा चुकी है।','info')
            return redirect(url_for('user_dashboard'))
        c.execute('INSERT INTO interests (profile_id,sender_name,sender_mobile,message,created_at,status,sender_user_id,sender_profile_id,receiver_response) VALUES(?,?,?,?,?,\'new\',?, ?,\'pending\')',
            (pid,sender['name'],sender['mobile'],message,datetime.now().isoformat(timespec='seconds'),session['user_id'],sender['id']))
    flash('Interest Request Admin की मंजूरी के लिए भेज दी गई है।','success')
    return redirect(url_for('user_dashboard'))


@app.route('/interest/<int:iid>/respond/<action>', methods=['POST'])
@user_required
def receiver_interest_response(iid,action):
    if action not in ('accept','reject'):
        abort(400)
    with connect() as c:
        row=c.execute('SELECT i.id,i.status,p.user_id FROM interests i JOIN profiles p ON p.id=i.profile_id WHERE i.id=?',(iid,)).fetchone()
        if not row or row['user_id']!=session['user_id']:
            abort(404)
        if row['status']!='admin_approved':
            flash('पहले Admin की मंजूरी जरूरी है।','warning')
            return redirect(url_for('user_dashboard'))
        response='accepted' if action=='accept' else 'rejected'
        c.execute('UPDATE interests SET receiver_response=?,receiver_responded_at=?,status=? WHERE id=?',
                  (response,datetime.now().isoformat(timespec='seconds'),response,iid))
    flash('आपने Interest स्वीकार कर लिया है। अब दोनों के नंबर साझा होंगे।' if action=='accept' else 'आपने Interest अस्वीकार कर दिया है।','success')
    return redirect(url_for('user_dashboard'))


@app.route('/privacy')
def privacy():
    return render_template('policy.html', kind='privacy')


@app.route('/terms')
def terms():
    return render_template('policy.html', kind='terms')


@app.route('/uploads/<path:name>')
def uploaded(name):
    # A profile photo is public only after Admin approval.
    # Pending/rejected photos are visible only to the profile owner or Admin.
    with connect() as c:
        rows = c.execute(
            'SELECT user_id, status FROM profiles WHERE photo=?',
            (name,)
        ).fetchall()

    if not rows:
        abort(404)

    is_admin = bool(session.get('admin_id'))
    current_user_id = session.get('user_id')
    allowed = any(
        row['status'] in ('approved', 'verified')
        or is_admin
        or (current_user_id is not None and row['user_id'] == current_user_id)
        for row in rows
    )
    if not allowed:
        abort(404)

    return send_from_directory(UPLOADS, name, as_attachment=False, max_age=3600)


@app.route('/admin', methods=['GET', 'POST'])
def admin_login():
    if session.get('admin_id'):
        return redirect(url_for('dashboard'))
    ip = request.remote_addr or 'unknown'
    if request.method == 'POST':
        with connect() as c:
            recent = c.execute("SELECT COUNT(*) FROM login_attempts WHERE ip=? AND attempted_at>? AND success=0",
                               (ip, (datetime.now() - timedelta(minutes=15)).isoformat())).fetchone()[0]
            if recent >= 8:
                abort(429)
            row = c.execute('SELECT * FROM admins WHERE username=?', (request.form.get('username', ''),)).fetchone()
            ok = bool(row and check_password_hash(row['password_hash'], request.form.get('password', '')))
            c.execute('INSERT INTO login_attempts(ip,attempted_at,success) VALUES(?,?,?)', (ip, datetime.now().isoformat(), int(ok)))
        if ok:
            session.clear()
            session['admin_id'] = row['id']
            session.permanent = True
            log_admin_activity('admin_login', 'admin', row['id'], 'Admin logged in successfully')
            return redirect(url_for('dashboard'))
        flash('Incorrect username or password.', 'error')
    return render_template('admin_login.html')


@app.route('/admin/forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():
    if session.get('admin_id'):
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        email = request.form.get('email', '').strip().lower()
        now = datetime.now()
        with connect() as c:
            admin = c.execute('SELECT id,email FROM admins WHERE lower(email)=?', (email,)).fetchone()
            if admin:
                previous = c.execute('SELECT requested_at FROM admin_password_resets WHERE admin_id=?',
                                     (admin['id'],)).fetchone()
                if previous:
                    try:
                        if now - datetime.fromisoformat(previous['requested_at']) < timedelta(minutes=2):
                            flash('कृपया नया OTP माँगने से पहले 2 मिनट प्रतीक्षा करें।', 'error')
                            return render_template('admin_forgot_password.html')
                    except ValueError:
                        pass
                code = f'{secrets.randbelow(1000000):06d}'
                c.execute('''INSERT INTO admin_password_resets(admin_id,code_hash,expires_at,attempts,requested_at)
                             VALUES(?,?,?,?,?) ON CONFLICT(admin_id) DO UPDATE SET
                             code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,requested_at=excluded.requested_at''',
                          (admin['id'], generate_password_hash(code), (now + timedelta(minutes=10)).isoformat(), 0, now.isoformat()))
                # Commit the reset request before making the external API call.
                # This releases SQLite's write lock while Resend is contacted.
                c.commit()
                try:
                    send_admin_password_reset_email(email, code)
                    session['admin_reset_email'] = email
                    flash('यदि यह Admin का रजिस्टर्ड ईमेल है, तो OTP भेज दिया गया है।', 'success')
                    return redirect(url_for('admin_reset_password'))
                except Exception:
                    app.logger.exception('Admin password reset email could not be sent')
                    # Reuse the same connection; do not open a second writer while
                    # the first connection is still in this request's scope.
                    c.execute('DELETE FROM admin_password_resets WHERE admin_id=?', (admin['id'],))
                    c.commit()
                    flash('OTP ईमेल नहीं भेजा जा सका। Resend API सेटिंग जाँचें या सहायता से संपर्क करें।', 'error')
                    return render_template('admin_forgot_password.html')
        flash('यदि यह Admin का रजिस्टर्ड ईमेल है, तो OTP भेज दिया गया है। ईमेल न मिले तो Resend API और ADMIN_EMAIL सेटिंग जाँचें।', 'success')
    return render_template('admin_forgot_password.html')


@app.route('/admin/reset-password', methods=['GET', 'POST'])
def admin_reset_password():
    if session.get('admin_id'):
        return redirect(url_for('dashboard'))
    email = session.get('admin_reset_email')
    if not email:
        return redirect(url_for('admin_forgot_password'))
    if request.method == 'POST':
        code = request.form.get('otp', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        if len(password) < 12:
            flash('नया पासवर्ड कम-से-कम 12 अक्षरों का रखें।', 'error')
        elif password != confirm:
            flash('दोनों पासवर्ड एक जैसे नहीं हैं।', 'error')
        else:
            with connect() as c:
                admin = c.execute('SELECT id FROM admins WHERE lower(email)=?', (email,)).fetchone()
                reset = c.execute('SELECT * FROM admin_password_resets WHERE admin_id=?',
                                  (admin['id'],)).fetchone() if admin else None
                valid = bool(reset and datetime.fromisoformat(reset['expires_at']) > datetime.now()
                             and reset['attempts'] < 5 and check_password_hash(reset['code_hash'], code))
                if reset and not valid:
                    c.execute('UPDATE admin_password_resets SET attempts=attempts+1 WHERE admin_id=?', (admin['id'],))
                if valid:
                    c.execute('UPDATE admins SET password_hash=? WHERE id=?', (generate_password_hash(password), admin['id']))
                    c.execute('DELETE FROM admin_password_resets WHERE admin_id=?', (admin['id'],))
                    c.execute('DELETE FROM login_attempts WHERE ip=?', (request.remote_addr or 'unknown',))
                    session.clear()
                    flash('Admin पासवर्ड सफलतापूर्वक बदल गया। अब नए पासवर्ड से Login करें।', 'success')
                    return redirect(url_for('admin_login'))
            flash('OTP गलत है, समाप्त हो गया है या 5 प्रयास पूरे हो गए हैं। नया OTP प्राप्त करें।', 'error')
    return render_template('admin_reset_password.html', email=email)


def send_admin_password_reset_email(to_email, code):
    body = (
        f'आपका Regar Shaadi Admin Password Reset OTP {code} है। '
        'यह केवल 10 मिनट तक मान्य है। यदि आपने अनुरोध नहीं किया है, तो इस ईमेल को अनदेखा करें।'
    )
    send_resend_email(to_email, 'Regar Shaadi - Admin Password Reset OTP', body)


@app.route('/user/complaint', methods=['GET', 'POST'])
@user_required
def submit_complaint():
    if request.method == 'POST':
        subject = request.form.get('subject', '').strip()
        message = request.form.get('message', '').strip()
        if not subject or len(subject) > 120 or len(message) < 10 or len(message) > 2000:
            flash('कृपया विषय और कम-से-कम 10 अक्षरों में पूरी जानकारी भरें।', 'error')
            return redirect(url_for('submit_complaint'))
        now = datetime.now().isoformat(timespec='seconds')
        # Older databases may have a required complaints.name column.
        # Use the currently selected profile name so old and new schemas both work.
        profile = _active_profile(session['user_id'])
        complainant_name = (profile['name'] if profile and profile['name'] else session.get('user_email', 'User'))
        with connect() as c:
            recent = c.execute('''SELECT id FROM complaints
                                  WHERE user_id=? AND subject=? AND message=? AND created_at>=?''',
                               (session['user_id'], subject, message,
                                (datetime.now()-timedelta(minutes=2)).isoformat())).fetchone()
            if recent:
                flash('यह शिकायत अभी-अभी भेजी जा चुकी है।', 'warning')
            else:
                complaint_columns = {row['name'] for row in c.execute('PRAGMA table_info(complaints)').fetchall()}
                if 'name' in complaint_columns:
                    c.execute('''INSERT INTO complaints(name,user_id,subject,message,status,created_at,updated_at)
                                 VALUES(?,?,?,?, 'open',?,?)''',
                              (complainant_name, session['user_id'], subject, message, now, now))
                else:
                    c.execute('''INSERT INTO complaints(user_id,subject,message,status,created_at,updated_at)
                                 VALUES(?,?,?,'open',?,?)''',
                              (session['user_id'], subject, message, now, now))
                flash('आपकी शिकायत Admin को भेज दी गई है। आप इसकी स्थिति इसी पेज पर देख सकते हैं।', 'success')
        return redirect(url_for('submit_complaint'))
    with connect() as c:
        complaints = c.execute('''SELECT id,subject,message,status,created_at,updated_at
                                  FROM complaints WHERE user_id=? ORDER BY created_at DESC LIMIT 30''',
                               (session['user_id'],)).fetchall()
    return render_template('complaint.html', complaints=complaints)


@app.route('/admin/complaint/<int:complaint_id>/<status>', methods=['POST'])
@admin_required
def update_complaint_status(complaint_id, status):
    if status not in ('in_progress', 'resolved', 'rejected', 'open'):
        abort(400)
    with connect() as c:
        row = c.execute('SELECT id,user_id,status FROM complaints WHERE id=?', (complaint_id,)).fetchone()
        if not row:
            abort(404)
        old_status = row['status']
        c.execute('UPDATE complaints SET status=?,updated_at=? WHERE id=?',
                  (status, datetime.now().isoformat(timespec='seconds'), complaint_id))
    log_admin_activity('complaint_status_changed', 'complaint', complaint_id,
                       f'Complaint status changed from {old_status} to {status}; member user ID {row["user_id"]}')
    flash('Complaint status updated.', 'success')
    return redirect(url_for('dashboard') + '#complaints')


@app.route('/admin/dashboard')
@admin_required
def dashboard():
    today = date.today()
    first_this_month = today.replace(day=1)
    last_month_end = first_this_month - timedelta(days=1)
    last_month_start = last_month_end.replace(day=1)
    six_months_start = today - timedelta(days=183)
    fy_start_year = today.year if today.month >= 4 else today.year - 1
    fy_start = date(fy_start_year, 4, 1).isoformat()
    with connect() as c:
        profiles = c.execute('SELECT * FROM profiles ORDER BY created_at DESC').fetchall()
        interests = c.execute('''
            SELECT i.*, p.name AS profile_name, p.mobile AS receiver_mobile,
                   p.email AS receiver_email,
                   COALESCE(sp.name, i.sender_name) AS sender_display_name,
                   COALESCE(sp.mobile, i.sender_mobile) AS sender_display_mobile
            FROM interests i
            JOIN profiles p ON p.id=i.profile_id
            LEFT JOIN profiles sp ON sp.id=i.sender_profile_id
            ORDER BY i.created_at DESC
        ''').fetchall()
        interest_counts = {s: c.execute('SELECT COUNT(*) FROM interests WHERE status=?', (s,)).fetchone()[0]
                           for s in ('new', 'admin_approved', 'accepted', 'rejected')}
        counts = {s: c.execute('SELECT COUNT(*) FROM profiles WHERE status=?', (s,)).fetchone()[0]
                  for s in ('awaiting_otp', 'pending', 'approved', 'verified', 'rejected')}
        dashboard_metrics = {
            'total_members': c.execute("SELECT COUNT(*) FROM profiles WHERE status!='awaiting_otp'").fetchone()[0],
            'verified_members': c.execute("SELECT COUNT(*) FROM profiles WHERE status IN ('approved','verified')").fetchone()[0],
            'pending_members': counts['pending'],
            'rejected_members': counts['rejected'],
            'today_new_members': c.execute("SELECT COUNT(*) FROM profiles WHERE status!='awaiting_otp' AND substr(created_at,1,10)=?", (today.isoformat(),)).fetchone()[0],
            'interests_sent': c.execute('SELECT COUNT(*) FROM interests').fetchone()[0],
            'interests_accepted': c.execute("SELECT COUNT(*) FROM interests WHERE status='accepted'").fetchone()[0],
        }
        members = c.execute('''SELECT u.id,u.email,u.membership_type,u.premium_started_at,u.premium_expires_at,
                               COUNT(i.id) AS interest_count
                               FROM users u LEFT JOIN interests i ON i.sender_user_id=u.id
                               GROUP BY u.id ORDER BY u.created_at DESC''').fetchall()
        def payment_total(where_sql='', params=()):
            row = c.execute('SELECT COALESCE(SUM(amount_paise),0) FROM premium_payments ' + where_sql, params).fetchone()
            return int(row[0] or 0)
        financial_metrics = {
            'total': payment_total(),
            'last_month': payment_total('WHERE substr(paid_at,1,10) BETWEEN ? AND ?', (last_month_start.isoformat(), last_month_end.isoformat())),
            'last_six_months': payment_total('WHERE substr(paid_at,1,10) >= ?', (six_months_start.isoformat(),)),
            'financial_year': payment_total('WHERE substr(paid_at,1,10) >= ?', (fy_start,)),
        }
        payments = c.execute('''SELECT pp.id,pp.amount_paise,pp.paid_at,pp.method,pp.reference,pp.note,
                                       u.email,
                                       (SELECT p.name FROM profiles p WHERE p.user_id=u.id ORDER BY p.id LIMIT 1) AS member_name
                                FROM premium_payments pp JOIN users u ON u.id=pp.user_id
                                ORDER BY pp.paid_at DESC, pp.id DESC LIMIT 100''').fetchall()
        complaints = c.execute('''SELECT c.id,c.subject,c.message,c.status,c.created_at,c.updated_at,
                                         u.email,
                                         (SELECT p.name FROM profiles p WHERE p.user_id=u.id ORDER BY p.id LIMIT 1) AS member_name,
                                         (SELECT p.mobile FROM profiles p WHERE p.user_id=u.id ORDER BY p.id LIMIT 1) AS member_mobile
                                  FROM complaints c JOIN users u ON u.id=c.user_id
                                  ORDER BY CASE c.status WHEN 'open' THEN 0 WHEN 'in_progress' THEN 1 ELSE 2 END,
                                           c.created_at DESC LIMIT 200''').fetchall()
        complaint_counts = {s: c.execute('SELECT COUNT(*) FROM complaints WHERE status=?', (s,)).fetchone()[0]
                            for s in ('open','in_progress','resolved','rejected')}
    backups = sorted(BACKUPS.glob('RegarShaadi_backup_*.zip'), key=lambda p: p.stat().st_mtime, reverse=True)
    return render_template('dashboard.html', profiles=profiles, interests=interests,
                           interest_counts=interest_counts, counts=counts, dashboard_metrics=dashboard_metrics,
                           backups=backups[:5], members=members, financial_metrics=financial_metrics,
                           payments=payments, today_iso=today.isoformat(),
                           complaints=complaints, complaint_counts=complaint_counts)


@app.route('/admin/activity-log')
@admin_required
def admin_activity_log():
    with connect() as c:
        logs = c.execute('''SELECT l.id,l.action,l.target_type,l.target_id,l.details,l.ip_address,l.created_at,
                                   a.username
                            FROM admin_activity_logs l
                            LEFT JOIN admins a ON a.id=l.admin_id
                            ORDER BY l.id DESC LIMIT 300''').fetchall()
    return render_template('admin_activity_log.html', logs=logs)


@app.route('/admin/payment/add', methods=['POST'])
@admin_required
def add_premium_payment():
    raw_user_id = request.form.get('user_id', '').strip()
    raw_amount = request.form.get('amount', '').strip()
    paid_at = request.form.get('paid_at', '').strip()
    method = request.form.get('method', '').strip().lower()
    reference = request.form.get('reference', '').strip()[:100]
    note = request.form.get('note', '').strip()[:300]
    if method not in ('upi', 'cash', 'bank', 'other'):
        abort(400)
    try:
        user_id = int(raw_user_id)
        amount = float(raw_amount)
        paid_date = date.fromisoformat(paid_at)
        amount_paise = int(round(amount * 100))
        if paid_date > date.today() or amount <= 0 or amount > 1000000 or abs(amount_paise / 100 - amount) > 0.000001:
            raise ValueError
    except (TypeError, ValueError):
        flash('कृपया सदस्य, सही राशि और भुगतान की तारीख भरें।', 'error')
        return redirect(url_for('dashboard') + '#finance')
    with connect() as c:
        member = c.execute('SELECT id FROM users WHERE id=?', (user_id,)).fetchone()
        if not member:
            abort(404)
        c.execute('''INSERT INTO premium_payments
                     (user_id,amount_paise,paid_at,method,reference,note,created_at)
                     VALUES(?,?,?,?,?,?,?)''',
                  (user_id, amount_paise, paid_date.isoformat(), method, reference, note,
                   datetime.now().isoformat(timespec='seconds')))
        # A recorded real payment activates/renews the existing 90-day Premium plan.
        now = datetime.now()
        current = c.execute('SELECT premium_expires_at FROM users WHERE id=?', (user_id,)).fetchone()
        try:
            current_expiry = datetime.fromisoformat(current['premium_expires_at']) if current and current['premium_expires_at'] else None
        except (TypeError, ValueError):
            current_expiry = None
        start = current_expiry if current_expiry and current_expiry > now else now
        expiry = start + timedelta(days=90)
        c.execute("UPDATE users SET membership_type='premium',premium_started_at=?,premium_expires_at=? WHERE id=?",
                  (now.isoformat(timespec='seconds'), expiry.isoformat(timespec='seconds'), user_id))
    log_admin_activity('premium_payment_recorded', 'user', user_id,
                       f'Payment recorded: INR {amount:.2f} via {method}; Premium renewed for 90 days')
    flash('भुगतान दर्ज हो गया और Premium अवधि अपडेट कर दी गई।', 'success')
    return redirect(url_for('dashboard') + '#finance')


@app.route('/admin/interest/<int:iid>/<action>', methods=['POST'])
@admin_required
def interest_action(iid,action):
    if action not in ('approved','rejected'):
        abort(400)
    with connect() as c:
        row=c.execute('SELECT id,status FROM interests WHERE id=?',(iid,)).fetchone()
        if not row:
            abort(404)
        if action=='approved':
            if row['status']!='new':
                flash('यह Request अब Pending नहीं है।','warning')
            else:
                c.execute("UPDATE interests SET status='admin_approved' WHERE id=?",(iid,))
                flash('Admin ने Request मंजूर कर दी। Sender को Receiver का नंबर दिखेगा; Receiver Accept करेगा तभी Sender का नंबर साझा होगा।','success')
        else:
            c.execute("UPDATE interests SET status='rejected',receiver_response='rejected' WHERE id=?",(iid,))
            flash('Interest Request Reject कर दी गई।','success')
    log_admin_activity('interest_' + action, 'interest', iid, 'Interest request ' + action)
    return redirect(url_for('dashboard'))



@app.route('/admin/membership/<int:uid>/grant-premium', methods=['POST'])
@admin_required
def grant_premium(uid):
    now=datetime.now()
    expiry=now+timedelta(days=90)
    with connect() as c:
        cur=c.execute("UPDATE users SET membership_type='premium',premium_started_at=?,premium_expires_at=? WHERE id=?",
                      (now.isoformat(timespec='seconds'),expiry.isoformat(timespec='seconds'),uid))
        if cur.rowcount==0:
            abort(404)
    log_admin_activity('premium_granted', 'user', uid, 'Premium granted for 90 days')
    flash('Premium 90 दिनों के लिए सक्रिय कर दिया गया। Payment Gateway बाद में जोड़ा जाएगा।','success')
    return redirect(url_for('dashboard'))


@app.route('/admin/profile/<int:pid>')
@admin_required
def admin_profile_detail(pid):
    """Show the complete submitted profile to an authenticated Admin."""
    with connect() as c:
        profile = c.execute('SELECT * FROM profiles WHERE id=?', (pid,)).fetchone()
    if not profile:
        abort(404)
    return render_template('admin_profile_detail.html', profile=profile)


@app.route('/admin/profile/<int:pid>/<action>', methods=['POST'])
@admin_required
def profile_action(pid, action):
    if action not in ('approved', 'verified', 'rejected', 'pending'):
        abort(400)
    notice = None
    with connect() as c:
        profile = c.execute('SELECT id, name, email, status, verification_count FROM profiles WHERE id=?', (pid,)).fetchone()
        if not profile or profile['status'] == 'awaiting_otp':
            abort(404)
        was_verified = profile['status'] in ('approved', 'verified')
        if action in ('approved', 'verified') and not was_verified:
            is_reverification = int(profile['verification_count'] or 0) > 0
            c.execute('UPDATE profiles SET status=?, verification_count=COALESCE(verification_count,0)+1 WHERE id=?', (action, pid))
            notice = (profile['email'], profile['name'], is_reverification)
        else:
            c.execute('UPDATE profiles SET status=? WHERE id=?', (action, pid))
    log_admin_activity('profile_' + action, 'profile', pid,
                       f'Profile status changed from {profile["status"]} to {action}')
    if notice:
        try:
            send_profile_status_email(notice[0], notice[1], notice[2])
            flash('Profile status updated. Notification email sent successfully.', 'success')
        except Exception:
            app.logger.exception('Profile approval notification email failed for profile %s', pid)
            flash('Profile status updated, but notification email could not be sent. Please check Resend API settings.', 'warning')
    else:
        flash('Profile status updated successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/admin/backup', methods=['POST'])
@admin_required
def manual_backup():
    backup_file = backup_once()
    if backup_file is None:
        flash('Backup नहीं बन सका: database file नहीं मिली।', 'error')
        return redirect(url_for('dashboard') + '#backups')
    log_admin_activity('manual_backup_created', 'backup', None,
                       f'Manual backup created successfully: {backup_file.name}')
    flash('Backup created successfully.', 'success')
    return redirect(url_for('dashboard'))


@app.route('/admin/logout', methods=['POST'])
@admin_required
def logout():
    log_admin_activity('admin_logout', 'admin', session.get('admin_id'), 'Admin logged out')
    session.clear()
    return redirect(url_for('admin_login'))


@app.errorhandler(413)
def too_large(e):
    return 'फोटो अधिकतम 4 MB की हो सकती है।', 413


@app.errorhandler(429)
def too_many(e):
    return 'बहुत अधिक लॉगिन प्रयास हुए। 15 मिनट बाद पुनः प्रयास करें।', 429


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=int(os.environ.get('PORT', 5000)), debug=False)
