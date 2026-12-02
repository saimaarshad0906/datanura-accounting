from flask import Flask, request, jsonify, send_from_directory, Response, g
from flask_cors import CORS
import sqlite3, json, os, datetime, urllib.request, urllib.error, re, shutil, hashlib, difflib, math, secrets, hmac

app = Flask(__name__, static_folder='../frontend', static_url_path='')
BASE_DIR = os.path.dirname(__file__)
DATA_DIR = os.environ.get('DATANURA_DATA_DIR', BASE_DIR)
DB = os.environ.get('DATANURA_DB', os.path.join(DATA_DIR, 'datanura.db'))
AUTH_DB = os.environ.get('DATANURA_AUTH_DB', os.path.join(DATA_DIR, 'datanura_auth.db'))
TENANT_DIR = os.environ.get('DATANURA_TENANT_DIR', os.path.join(DATA_DIR, 'tenants'))
SECRET_FILE = os.environ.get('DATANURA_SECRET_FILE', os.path.join(DATA_DIR, '.datanura_keys.env'))
SESSION_TTL_HOURS = int(os.environ.get('DATANURA_SESSION_TTL_HOURS', '12'))
_MIGRATED_DB_PATHS = set()

# CORS: same-origin by default. Set DATANURA_ALLOWED_ORIGINS to a comma separated
# list only if the frontend is genuinely served from another domain.
_ALLOWED_ORIGINS = [o.strip() for o in os.environ.get('DATANURA_ALLOWED_ORIGINS', '').split(',') if o.strip()]
if _ALLOWED_ORIGINS:
    CORS(app, origins=_ALLOWED_ORIGINS, supports_credentials=True,
         allow_headers=['Content-Type', 'X-Auth-Token', 'X-Tenant-Id', 'X-Username', 'X-User-Role'])

def load_secret_file():
    if not os.path.exists(SECRET_FILE):
        return
    try:
        with open(SECRET_FILE, 'r', encoding='utf-8') as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and value and key not in os.environ:
                    os.environ[key] = value
    except Exception:
        pass

load_secret_file()

def server_api_key_for_model(model):
    model = (model or '').lower()
    env_map = {
        'gemini': 'DATANURA_GEMINI_API_KEY',
        'gemini-flash': 'DATANURA_GEMINI_API_KEY',
        'deepseek': 'DATANURA_DEEPSEEK_API_KEY',
        'mistral': 'DATANURA_MISTRAL_API_KEY',
        'claude': 'DATANURA_CLAUDE_API_KEY',
        'gpt4': 'DATANURA_OPENAI_API_KEY',
        'grok': 'DATANURA_GROK_API_KEY',
    }
    primary = os.environ.get(env_map.get(model, ''), '').strip()
    return primary or os.environ.get('DATANURA_DEFAULT_AI_API_KEY', '').strip()

def ensure_db_file(path=DB):
    os.makedirs(os.path.dirname(path), exist_ok=True)

def open_db(path):
    ensure_db_file(path)
    conn = sqlite3.connect(path, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    try:
        conn.execute("PRAGMA journal_mode = WAL")
    except sqlite3.Error:
        pass
    return conn

def safe_tenant_id(value):
    value = (value or '').strip().lower()
    value = re.sub(r'[^a-z0-9_-]+', '-', value).strip('-')
    return value[:80]

def tenant_db_path(tenant_id):
    tenant_id = safe_tenant_id(tenant_id)
    if not tenant_id:
        return DB
    return os.path.join(TENANT_DIR, tenant_id + '.db')

def request_tenant_id():
    """Raw X-Tenant-Id header. ONLY safe to use for the pre-login endpoints
    (login / signup). Everything else must use effective_tenant_id(), which
    reads the tenant from the verified server-side session instead."""
    try:
        return safe_tenant_id(request.headers.get('X-Tenant-Id') or request.headers.get('X-Company-Id') or '')
    except RuntimeError:
        return ''

def effective_tenant_id():
    """Tenant of the authenticated session. Falls back to the header only on
    the public login/signup endpoints, where no session exists yet."""
    ctx = auth_context()
    if ctx is not None:
        return ctx['tenant_id']
    try:
        if request.path in PUBLIC_PATHS:
            return request_tenant_id()
    except RuntimeError:
        pass
    return ''

def get_db():
    tenant_id = effective_tenant_id()
    path = tenant_db_path(tenant_id) if tenant_id else DB
    if path not in _MIGRATED_DB_PATHS:
        init_db(path, backup=False)
        _MIGRATED_DB_PATHS.add(path)
    return open_db(path)

def get_auth_db():
    return open_db(AUTH_DB)

def token_digest(token):
    return hashlib.sha256(('datanura-session:' + str(token or '')).encode()).hexdigest()

def create_session(tenant_id, username, role):
    """Issue a random, server-side session token. The raw token is returned to
    the client once; only its digest is stored."""
    token = secrets.token_urlsafe(32)
    expires = (datetime.datetime.now() + datetime.timedelta(hours=SESSION_TTL_HOURS)).isoformat(timespec='seconds')
    auth_db = get_auth_db()
    try:
        auth_db.execute("DELETE FROM sessions WHERE expires_at < ?", (datetime.datetime.now().isoformat(timespec='seconds'),))
        auth_db.execute(
            "INSERT INTO sessions(token_hash,tenant_id,username,role,expires_at) VALUES(?,?,?,?,?)",
            (token_digest(token), safe_tenant_id(tenant_id), (username or '').strip().lower(), (role or '').strip().lower(), expires))
        auth_db.commit()
    finally:
        auth_db.close()
    return token

def destroy_session(token):
    if not token:
        return
    auth_db = get_auth_db()
    try:
        auth_db.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))
        auth_db.commit()
    finally:
        auth_db.close()

def init_auth_db():
    db = get_auth_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS tenants (
        id TEXT PRIMARY KEY,
        company_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS tenant_users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        tenant_id TEXT NOT NULL,
        username TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','accountant','viewer')),
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT (datetime('now')),
        FOREIGN KEY(tenant_id) REFERENCES tenants(id)
    );
    CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at TEXT DEFAULT (datetime('now')),
        expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
    """)
    # Older builds declared tenant_users.username as globally UNIQUE, which let one
    # tenant overwrite/lock out an identically named user in another tenant.
    # Rebuild the table so uniqueness is scoped to (tenant_id, username).
    try:
        sql = db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tenant_users'").fetchone()
        if sql and 'UNIQUE' in (sql['sql'] or '').upper().split('ROLE')[0]:
            db.executescript("""
                ALTER TABLE tenant_users RENAME TO tenant_users_old;
                CREATE TABLE tenant_users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    username TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin','accountant','viewer')),
                    active INTEGER DEFAULT 1,
                    created_at TEXT DEFAULT (datetime('now')),
                    FOREIGN KEY(tenant_id) REFERENCES tenants(id)
                );
                INSERT INTO tenant_users(id,tenant_id,username,password_hash,role,active,created_at)
                    SELECT id,tenant_id,username,password_hash,role,active,created_at FROM tenant_users_old;
                DROP TABLE tenant_users_old;
            """)
    except sqlite3.Error:
        pass
    for ddl in (
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_tenant_users_scoped ON tenant_users(tenant_id, username)",
        "CREATE INDEX IF NOT EXISTS idx_tenant_users_username ON tenant_users(username)",
    ):
        try:
            db.execute(ddl)
        except sqlite3.Error:
            pass
    db.commit()
    db.close()

def init_db(path=None, backup=True):
    db = open_db(path or DB)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS company (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        ntn TEXT DEFAULT '', strn TEXT DEFAULT '',
        business_types TEXT DEFAULT '[]',
        ai_model TEXT DEFAULT 'gemini',
        api_key TEXT DEFAULT '',
        language TEXT DEFAULT 'all',
        ob_done INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT,
        name TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL CHECK(type IN ('Asset','Liability','Equity','Income','Expense')),
        balance REAL DEFAULT 0,
        is_system INTEGER DEFAULT 0,
        cash_bank INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS parties (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        type TEXT NOT NULL CHECK(type IN ('vendor','customer','both','employee')),
        phone TEXT DEFAULT '', ntn TEXT DEFAULT '',
        balance REAL DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS items (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        unit TEXT DEFAULT 'units',
        category TEXT DEFAULT 'General',
        sale_rate REAL DEFAULT 0,
        purchase_rate REAL DEFAULT 0,
        qty_on_hand REAL DEFAULT 0,
        min_qty REAL DEFAULT 0,
        is_service INTEGER DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS tax_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        rule_type TEXT NOT NULL DEFAULT 'sales_tax',
        rate REAL DEFAULT 0,
        account_name TEXT DEFAULT '',
        effective_from TEXT DEFAULT '2026-07-01',
        active INTEGER DEFAULT 1,
        notes TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS journal_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date TEXT NOT NULL,
        description TEXT NOT NULL,
        entry_type TEXT NOT NULL,
        total_amount REAL DEFAULT 0,
        status TEXT DEFAULT 'posted',
        original_text TEXT DEFAULT '',
        wht_certificate_no TEXT DEFAULT '',
        wht_cpr_no TEXT DEFAULT '',
        wht_payment_date TEXT DEFAULT '',
        wht_section TEXT DEFAULT '',
        wht_notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS journal_lines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id INTEGER NOT NULL REFERENCES journal_entries(id),
        account_id INTEGER NOT NULL REFERENCES accounts(id),
        account_name TEXT NOT NULL,
        debit REAL DEFAULT 0,
        credit REAL DEFAULT 0,
        party_name TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS stock_movements (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        item_id INTEGER REFERENCES items(id),
        item_name TEXT NOT NULL,
        movement_type TEXT NOT NULL,
        qty REAL NOT NULL,
        rate REAL DEFAULT 0,
        party_name TEXT DEFAULT '',
        entry_id INTEGER REFERENCES journal_entries(id),
        date TEXT DEFAULT (date('now')),
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS employees (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        designation TEXT DEFAULT '',
        basic_salary REAL DEFAULT 0,
        joining_date TEXT DEFAULT '',
        status TEXT DEFAULT 'active',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS fixed_assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        category TEXT DEFAULT 'Equipment',
        purchase_date TEXT NOT NULL,
        cost REAL NOT NULL,
        dep_method TEXT DEFAULT 'straight_line',
        dep_rate REAL DEFAULT 10,
        book_value REAL NOT NULL,
        entry_id INTEGER REFERENCES journal_entries(id),
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS ai_conversations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_message TEXT NOT NULL,
        ai_response TEXT DEFAULT '',
        entry_data TEXT DEFAULT '',
        status TEXT DEFAULT 'pending',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS bom (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        product_name TEXT NOT NULL UNIQUE,
        output_unit TEXT DEFAULT 'units',
        sale_rate REAL DEFAULT 0,
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS bom_lines (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bom_id INTEGER NOT NULL REFERENCES bom(id) ON DELETE CASCADE,
        item_id INTEGER REFERENCES items(id),
        item_name TEXT NOT NULL,
        qty REAL NOT NULL,
        unit TEXT DEFAULT 'units'
    );
    CREATE TABLE IF NOT EXISTS production_orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        date TEXT NOT NULL,
        bom_id INTEGER REFERENCES bom(id),
        product_name TEXT NOT NULL,
        qty REAL NOT NULL,
        total_cost REAL DEFAULT 0,
        status TEXT DEFAULT 'posted',
        entry_id INTEGER REFERENCES journal_entries(id),
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS recipes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        ingredients TEXT DEFAULT '[]',
        cost REAL DEFAULT 0,
        sale_price REAL DEFAULT 0,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','accountant','viewer')),
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS cpr_challans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id INTEGER REFERENCES journal_entries(id),
        voucher_no TEXT DEFAULT '',
        cpr_no TEXT NOT NULL,
        challan_type TEXT DEFAULT 'WHT',
        tax_period TEXT DEFAULT '',
        due_date TEXT DEFAULT '',
        payment_date TEXT DEFAULT '',
        amount REAL DEFAULT 0,
        status TEXT DEFAULT 'pending',
        bank_name TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        created_at TEXT DEFAULT (datetime('now'))
    );
    """)
    existing_cols = {r['name'] for r in db.execute("PRAGMA table_info(journal_entries)").fetchall()}
    for col, ddl in {
        'voucher_no': "ALTER TABLE journal_entries ADD COLUMN voucher_no TEXT DEFAULT ''",
        'reference_no': "ALTER TABLE journal_entries ADD COLUMN reference_no TEXT DEFAULT ''",
        'reversed_entry_id': "ALTER TABLE journal_entries ADD COLUMN reversed_entry_id INTEGER",
        'tax_data': "ALTER TABLE journal_entries ADD COLUMN tax_data TEXT DEFAULT ''",
        'wht_certificate_no': "ALTER TABLE journal_entries ADD COLUMN wht_certificate_no TEXT DEFAULT ''",
        'wht_cpr_no': "ALTER TABLE journal_entries ADD COLUMN wht_cpr_no TEXT DEFAULT ''",
        'wht_payment_date': "ALTER TABLE journal_entries ADD COLUMN wht_payment_date TEXT DEFAULT ''",
        'wht_section': "ALTER TABLE journal_entries ADD COLUMN wht_section TEXT DEFAULT ''",
        'wht_notes': "ALTER TABLE journal_entries ADD COLUMN wht_notes TEXT DEFAULT ''",
        'tax_uuid': "ALTER TABLE journal_entries ADD COLUMN tax_uuid TEXT DEFAULT ''",
        'tax_doc_type': "ALTER TABLE journal_entries ADD COLUMN tax_doc_type TEXT DEFAULT ''",
        'tax_doc_no': "ALTER TABLE journal_entries ADD COLUMN tax_doc_no TEXT DEFAULT ''",
        'tax_note_reason': "ALTER TABLE journal_entries ADD COLUMN tax_note_reason TEXT DEFAULT ''",
        'source_voucher_no': "ALTER TABLE journal_entries ADD COLUMN source_voucher_no TEXT DEFAULT ''",
        'source_entry_id': "ALTER TABLE journal_entries ADD COLUMN source_entry_id INTEGER",
    }.items():
        if col not in existing_cols:
            db.execute(ddl)
    party_cols = {r['name'] for r in db.execute("PRAGMA table_info(parties)").fetchall()}
    for col, ddl in {
        'strn': "ALTER TABLE parties ADD COLUMN strn TEXT DEFAULT ''",
        'cnic': "ALTER TABLE parties ADD COLUMN cnic TEXT DEFAULT ''",
        'tax_status': "ALTER TABLE parties ADD COLUMN tax_status TEXT DEFAULT 'filer'",
        'sales_tax_registered': "ALTER TABLE parties ADD COLUMN sales_tax_registered INTEGER DEFAULT 0",
        'province': "ALTER TABLE parties ADD COLUMN province TEXT DEFAULT ''",
        'wht_applicable': "ALTER TABLE parties ADD COLUMN wht_applicable INTEGER DEFAULT 0",
        'tax_notes': "ALTER TABLE parties ADD COLUMN tax_notes TEXT DEFAULT ''",
    }.items():
        if col not in party_cols:
            db.execute(ddl)
    item_cols = {r['name'] for r in db.execute("PRAGMA table_info(items)").fetchall()}
    for col, ddl in {
        'tax_category': "ALTER TABLE items ADD COLUMN tax_category TEXT DEFAULT 'standard'",
        'sales_tax_rate': "ALTER TABLE items ADD COLUMN sales_tax_rate REAL DEFAULT 18",
        'wht_sale_rate': "ALTER TABLE items ADD COLUMN wht_sale_rate REAL DEFAULT 0",
        'wht_purchase_rate': "ALTER TABLE items ADD COLUMN wht_purchase_rate REAL DEFAULT 0",
        'fed_rate': "ALTER TABLE items ADD COLUMN fed_rate REAL DEFAULT 0",
        'tax_inclusive': "ALTER TABLE items ADD COLUMN tax_inclusive INTEGER DEFAULT 0",
        'hs_code': "ALTER TABLE items ADD COLUMN hs_code TEXT DEFAULT ''",
        'sro_ref': "ALTER TABLE items ADD COLUMN sro_ref TEXT DEFAULT ''",
        'fbr_item_code': "ALTER TABLE items ADD COLUMN fbr_item_code TEXT DEFAULT ''",
        'tax_profile_notes': "ALTER TABLE items ADD COLUMN tax_profile_notes TEXT DEFAULT ''",
    }.items():
        if col not in item_cols:
            db.execute(ddl)
    company_cols = {r['name'] for r in db.execute("PRAGMA table_info(company)").fetchall()}
    for col, ddl in {
        'allow_negative_cash': "ALTER TABLE company ADD COLUMN allow_negative_cash INTEGER DEFAULT 0",
        'default_tax_rate': "ALTER TABLE company ADD COLUMN default_tax_rate REAL DEFAULT 0",
        'fiscal_year_start': "ALTER TABLE company ADD COLUMN fiscal_year_start TEXT DEFAULT '01-01'",
        'locked_until': "ALTER TABLE company ADD COLUMN locked_until TEXT DEFAULT ''",
    }.items():
        if col not in company_cols:
            db.execute(ddl)
    account_cols = {r['name'] for r in db.execute("PRAGMA table_info(accounts)").fetchall()}
    if 'cash_bank' not in account_cols:
        db.execute("ALTER TABLE accounts ADD COLUMN cash_bank INTEGER DEFAULT 0")
    if db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0:
        accs = [
            ('1000','Cash in Hand','Asset',1),
            ('1010','Bank - MCB','Asset',1),
            ('1020','Bank - HBL','Asset',1),
            ('1030','Bank - UBL','Asset',1),
            ('1100','Accounts Receivable','Asset',1),
            ('1200','Stock / Inventory','Asset',1),
            ('1300','Fixed Assets','Asset',1),
            ('2000','Accounts Payable','Liability',1),
            ('2100','Salaries Payable','Liability',1),
            ('2200','GST Payable','Liability',1),
            ('2210','Output Sales Tax Payable','Liability',1),
            ('2220','FED Payable','Liability',1),
            ('2230','Further Tax Payable','Liability',1),
            ('2240','WHT Payable','Liability',1),
            ('1250','Input Sales Tax Receivable','Asset',1),
            ('1260','WHT Receivable','Asset',1),
            ('1270','Advance Income Tax','Asset',1),
            ('2250','Income Tax Payable','Liability',1),
            ('3000','Owner Equity','Equity',1),
            ('3100','Retained Earnings','Equity',1),
            ('4000','Sales Revenue','Income',1),
            ('4100','Other Income','Income',1),
            ('5000','Purchase / COGS','Expense',1),
            ('5100','Salaries Expense','Expense',1),
            ('5200','Rent Expense','Expense',1),
            ('5300','Utility Expense','Expense',1),
            ('5400','Miscellaneous Expense','Expense',1),
            ('5500','Depreciation Expense','Expense',1),
            ('5600','Transport Expense','Expense',1),
            ('5700','Income Tax Expense','Expense',1),
        ]
        db.executemany("INSERT OR IGNORE INTO accounts(code,name,type,is_system) VALUES(?,?,?,?)", accs)
    tax_accs = [
        ('2210','Output Sales Tax Payable','Liability',1),
        ('2220','FED Payable','Liability',1),
        ('2230','Further Tax Payable','Liability',1),
        ('2240','WHT Payable','Liability',1),
        ('1250','Input Sales Tax Receivable','Asset',1),
        ('1260','WHT Receivable','Asset',1),
        ('1270','Advance Income Tax','Asset',1),
        ('2250','Income Tax Payable','Liability',1),
        ('5700','Income Tax Expense','Expense',1),
    ]
    db.executemany("INSERT OR IGNORE INTO accounts(code,name,type,is_system) VALUES(?,?,?,?)", tax_accs)
    db.execute("""
        UPDATE accounts
        SET cash_bank=1
        WHERE type='Asset' AND (
            name='Cash in Hand' OR name LIKE 'Bank -%' OR lower(name) LIKE '%bank%'
            OR lower(name) LIKE '%cash%' OR lower(name) LIKE '%wallet%' OR lower(name) LIKE '%current account%'
            OR lower(name) LIKE '%saving account%' OR lower(name) LIKE '%alfalah%' OR lower(name) LIKE '%faysal%'
            OR lower(name) LIKE '%askari%' OR lower(name) LIKE '%allied%' OR lower(name) LIKE '%hbl%'
            OR lower(name) LIKE '%mcb%' OR lower(name) LIKE '%ubl%' OR lower(name) LIKE '%meezan%'
            OR lower(name) LIKE '%js%' OR lower(name) LIKE '%bop%' OR lower(name) LIKE '%nbp%'
            OR lower(name) LIKE '%soneri%' OR lower(name) LIKE '%standard chartered%' OR lower(name) LIKE '%scb%'
            OR lower(name) LIKE '%bankislami%' OR lower(name) LIKE '%dubai islamic%'
        )
    """)
    # No default admin/admin123 style accounts are created any more; the first
    # account is created by signup. Legacy databases get theirs disabled once a
    # real user exists.
    disable_seeded_default_users(db)
    # Reports and the inventory recalculation scan these columns constantly.
    for ddl in (
        "CREATE INDEX IF NOT EXISTS idx_jl_entry ON journal_lines(entry_id)",
        "CREATE INDEX IF NOT EXISTS idx_jl_account ON journal_lines(account_id)",
        "CREATE INDEX IF NOT EXISTS idx_jl_account_name ON journal_lines(account_name)",
        "CREATE INDEX IF NOT EXISTS idx_jl_party ON journal_lines(party_name)",
        "CREATE INDEX IF NOT EXISTS idx_je_date ON journal_entries(date)",
        "CREATE INDEX IF NOT EXISTS idx_je_status_type ON journal_entries(status, entry_type)",
        "CREATE INDEX IF NOT EXISTS idx_sm_item ON stock_movements(item_id)",
        "CREATE INDEX IF NOT EXISTS idx_sm_entry ON stock_movements(entry_id)",
        # Voucher / tax document numbers must never repeat. On a legacy database
        # that already contains duplicates this simply stays absent and the
        # collision-checking allocator in _next_numbered_doc keeps things safe.
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_je_voucher_no ON journal_entries(voucher_no) WHERE voucher_no IS NOT NULL AND voucher_no <> ''",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_je_tax_doc_no ON journal_entries(tax_doc_no) WHERE tax_doc_no IS NOT NULL AND tax_doc_no <> ''",
    ):
        try:
            db.execute(ddl)
        except sqlite3.Error:
            pass
    default_tax_rules = [
        ('standard_sales_tax','Standard Sales Tax','sales_tax',18,'Output Sales Tax Payable','2026-07-01','Default standard sales tax rate. Verify item-specific SRO/schedule before filing.'),
        ('zero_rated','Zero Rated','sales_tax',0,'Output Sales Tax Payable','2026-07-01','Zero-rated category.'),
        ('exempt','Exempt','sales_tax',0,'Output Sales Tax Payable','2026-07-01','Exempt/no sales tax category.'),
        ('services_default','Services Tax Placeholder','sales_tax',0,'Output Sales Tax Payable','2026-07-01','Province-wise services tax must be configured by user.'),
        ('wht_receivable_default','WHT Receivable Default','wht_receivable',0,'WHT Receivable','2026-07-01','Configure section/category-wise WHT rate.'),
        ('wht_payable_default','WHT Payable Default','wht_payable',0,'WHT Payable','2026-07-01','Configure section/category-wise WHT rate.'),
        ('fed_default','FED Default','fed',0,'FED Payable','2026-07-01','Configure if FED applies.'),
        ('income_tax_profit_rate','Income Tax on Taxable Profit','income_tax',0,'Income Tax Payable','2026-07-01','P&L provision rate. Configure according to entity type and applicable tax year.'),
        ('minimum_tax_turnover_rate','Minimum Tax on Turnover','income_tax',0,'Income Tax Payable','2026-07-01','Optional turnover/minimum tax rate. Configure only when applicable.'),
        ('super_tax_rate','Super Tax / Additional Tax','income_tax',0,'Income Tax Payable','2026-07-01','Optional additional tax on taxable profit. Configure only when applicable.')
    ]
    db.executemany("""
        INSERT OR IGNORE INTO tax_rules(code,label,rule_type,rate,account_name,effective_from,notes)
        VALUES(?,?,?,?,?,?,?)
    """, default_tax_rules)
    db.commit()
    # Reports used to repair the ledger on every GET. They no longer write, so
    # the one-time catch-up for legacy databases happens here at startup.
    try:
        if db.execute("SELECT 1 FROM journal_entries LIMIT 1").fetchone():
            backfill_tax_identity(db)
            recalc_inventory_costs(db)
            recalc_party_balances(db)
            db.commit()
    except sqlite3.Error:
        db.rollback()
    db.close()
    if backup and path is None:
        ensure_daily_backup()

def backfill_tax_identity(db):
    """Give older tax vouchers their document number / UUID once, at startup,
    instead of writing to the database from inside a report GET."""
    rows = db.execute("""
        SELECT id, date, tax_doc_type FROM journal_entries
        WHERE COALESCE(tax_data,'') NOT IN ('','{}')
          AND (COALESCE(tax_uuid,'')='' OR COALESCE(tax_doc_no,'')='')
        ORDER BY date, id
    """).fetchall()
    for r in rows:
        ensure_tax_identity(db, r['id'], r['tax_doc_type'] or 'invoice', r['date'])
    return len(rows)

PBKDF2_ROUNDS = int(os.environ.get('DATANURA_PBKDF2_ROUNDS', '200000'))

def legacy_hash_password(password):
    """Hash format used by builds before per-user salting. Kept only so that
    existing users can still log in; their hash is upgraded on next login."""
    return hashlib.sha256(('datanura-local-salt:' + str(password or '')).encode()).hexdigest()

AI_LOG_KEEP = int(os.environ.get('DATANURA_AI_LOG_KEEP', '500'))

def prune_ai_conversations(db):
    """Raw chat text was retained forever. Keep only the most recent entries."""
    try:
        db.execute("""DELETE FROM ai_conversations WHERE id NOT IN (
                          SELECT id FROM ai_conversations ORDER BY id DESC LIMIT ?)""", (AI_LOG_KEEP,))
    except sqlite3.Error:
        pass

def hash_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac('sha256', str(password or '').encode(), salt, PBKDF2_ROUNDS)
    return f"pbkdf2${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"

def verify_password(password, stored):
    stored = str(stored or '')
    if stored.startswith('pbkdf2$'):
        try:
            _, rounds, salt_hex, digest_hex = stored.split('$', 3)
            digest = hashlib.pbkdf2_hmac('sha256', str(password or '').encode(), bytes.fromhex(salt_hex), int(rounds))
            return hmac.compare_digest(digest.hex(), digest_hex)
        except (ValueError, TypeError):
            return False
    return hmac.compare_digest(legacy_hash_password(password), stored)

def password_needs_upgrade(stored):
    return not str(stored or '').startswith('pbkdf2$')

# Credentials that older builds seeded into every new database. New databases no
# longer get them; existing ones are disabled by disable_seeded_default_users()
# as soon as a real account exists.
SEEDED_DEFAULTS = {'admin': 'admin123', 'accountant': 'accountant123', 'viewer': 'viewer123'}

def disable_seeded_default_users(db):
    """Deactivate leftover admin/admin123 style accounts, but never lock the
    owner out: they are only disabled once another active user exists."""
    rows = db.execute("SELECT id,username,password_hash,active FROM users").fetchall()
    seeded_ids = [r['id'] for r in rows
                  if r['username'] in SEEDED_DEFAULTS
                  and int(r['active'] or 0)
                  and verify_password(SEEDED_DEFAULTS[r['username']], r['password_hash'])]
    if not seeded_ids:
        return 0
    real_users = [r for r in rows if int(r['active'] or 0) and r['id'] not in seeded_ids]
    if not real_users:
        return 0
    db.executemany("UPDATE users SET active=0 WHERE id=?", [(i,) for i in seeded_ids])
    return len(seeded_ids)

def seeded_default_users_present(db):
    try:
        rows = db.execute("SELECT username,password_hash FROM users WHERE active=1").fetchall()
    except sqlite3.Error:
        return []
    return [r['username'] for r in rows
            if r['username'] in SEEDED_DEFAULTS and verify_password(SEEDED_DEFAULTS[r['username']], r['password_hash'])]

_DB_INITIALIZED = False

@app.before_request
def ensure_initialized():
    global _DB_INITIALIZED
    if not _DB_INITIALIZED:
        init_db()
        init_auth_db()
        _DB_INITIALIZED = True

PUBLIC_PATHS = {'/api/auth/login', '/api/auth/signup', '/api/auth/logout'}
ADMIN_PATHS = {'/api/reset-all', '/api/company', '/api/system/restore-backup',
               '/api/month-end/close', '/api/year-end/close', '/api/system/repair-all'}

def auth_context():
    """Resolve the caller from the server-side session table. Role and tenant
    come from the stored session, never from client supplied headers."""
    try:
        if not hasattr(g, '_auth_ctx'):
            g._auth_ctx = _load_auth_context()
        return g._auth_ctx
    except RuntimeError:
        # Called outside a request context (startup, CLI); nobody is signed in.
        return None

def _load_auth_context():
    try:
        token = (request.headers.get('X-Auth-Token') or '').strip()
    except RuntimeError:
        return None
    if not token:
        return None
    try:
        auth_db = get_auth_db()
        try:
            row = auth_db.execute(
                "SELECT tenant_id,username,role,expires_at FROM sessions WHERE token_hash=?",
                (token_digest(token),)
            ).fetchone()
        finally:
            auth_db.close()
    except sqlite3.Error:
        return None
    if not row:
        return None
    if str(row['expires_at'] or '') < datetime.datetime.now().isoformat(timespec='seconds'):
        destroy_session(token)
        return None
    role = (row['role'] or '').strip().lower()
    if role not in ('admin', 'accountant', 'viewer'):
        return None
    return {'tenant_id': safe_tenant_id(row['tenant_id'] or ''), 'username': row['username'], 'role': role}

def current_role():
    ctx = auth_context()
    return ctx['role'] if ctx else ''

def can_write():
    return current_role() in ('admin','accountant')

@app.before_request
def enforce_roles():
    path = request.path
    if request.method == 'OPTIONS':
        return None
    if not path.startswith('/api/'):
        return None
    if path in PUBLIC_PATHS:
        return None
    if not auth_context():
        return jsonify({'error':'Login required'}),401
    if request.method in ('GET','HEAD'):
        return None
    if path == '/api/auth/change-password':
        return None  # every signed-in user may change their own password
    if path.startswith('/api/auth/users') or path in ADMIN_PATHS:
        if current_role() != 'admin':
            return jsonify({'error':'Admin role required'}),403
    elif not can_write():
        return jsonify({'error':'Accountant/Admin role required'}),403
    return None

def make_backup(label='backup'):
    tenant_id = effective_tenant_id()
    backup_dir=backup_dir_for_tenant(tenant_id)
    os.makedirs(backup_dir,exist_ok=True)
    safe_label = re.sub(r'[^a-zA-Z0-9_-]+','-',label).strip('-') or 'backup'
    ts=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    dest=os.path.join(backup_dir,f'datanura-{safe_label}-{ts}.db')
    source = tenant_db_path(tenant_id) if tenant_id else DB
    shutil.copy2(source,dest)
    return dest

def backup_dir_for_tenant(tenant_id=''):
    tenant_id = safe_tenant_id(tenant_id) or 'local'
    return os.path.join(os.path.dirname(__file__),'backups',tenant_id)

def ensure_daily_backup():
    if not os.path.exists(DB):
        return None
    backup_dir=backup_dir_for_tenant('local')
    os.makedirs(backup_dir,exist_ok=True)
    today=datetime.date.today().strftime('%Y%m%d')
    prefix=f'datanura-auto-daily-{today}'
    if any(name.startswith(prefix) and name.endswith('.db') for name in os.listdir(backup_dir)):
        return None
    ts=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
    dest=os.path.join(backup_dir,f'datanura-auto-daily-{today}-{ts}.db')
    shutil.copy2(DB,dest)
    return dest

def _next_numbered_doc(db, column, prefix, year):
    """Next free number in a PREFIX-YYYY-NNNNN series.

    Uses the highest existing suffix (not a row count) so that voided, reversed
    or deleted vouchers can never make a number repeat, and re-checks for a
    collision before handing the number back.
    """
    pattern = f"{prefix}-{year}-%"
    rows = db.execute(
        f"SELECT {column} AS v FROM journal_entries WHERE {column} LIKE ?", (pattern,)
    ).fetchall()
    highest = 0
    for r in rows:
        try:
            highest = max(highest, int(str(r['v']).rsplit('-', 1)[1]))
        except (ValueError, IndexError):
            continue
    n = highest + 1
    while db.execute(f"SELECT 1 FROM journal_entries WHERE {column}=? LIMIT 1",
                     (f"{prefix}-{year}-{n:05d}",)).fetchone():
        n += 1
    return f"{prefix}-{year}-{n:05d}"

def _year_of(value):
    try:
        return datetime.date.fromisoformat(str(value)).year
    except (ValueError, TypeError):
        return datetime.date.today().year

def next_voucher_no(db, entry_type, entry_date=None):
    prefix = {
        'purchase':'PV', 'sale':'SV', 'receipt':'RV', 'payment':'PAY',
        'expense':'EX', 'salary':'SAL', 'asset':'FA', 'opening':'OB',
        'reversal':'REV', 'closing':'CL', 'transfer':'TRF'
    }.get(entry_type or '', 'JV')
    # Year comes from the entry date, so a back dated voucher is numbered in its
    # own year instead of the year the operator happened to type it in.
    return _next_numbered_doc(db, 'voucher_no', prefix, _year_of(entry_date) if entry_date else datetime.date.today().year)

def next_tax_doc_no(db, doc_type, doc_date=None):
    prefix = {
        'invoice': 'TINV',
        'debit_note': 'TDN',
        'credit_note': 'TCN',
        'adjustment_note': 'TAN',
    }.get((doc_type or '').strip(), 'TINV')
    return _next_numbered_doc(db, 'tax_doc_no', prefix, _year_of(doc_date) if doc_date else datetime.date.today().year)

def tax_uuid_for(voucher_no, entry_id):
    tenant = effective_tenant_id() or 'local'
    raw = f"{tenant}:{voucher_no or ''}:{entry_id or ''}"
    h = hashlib.sha256(raw.encode()).hexdigest()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"

def ensure_tax_identity(db, eid, doc_type='invoice', doc_date=None, source_entry=None, source_voucher='', reason=''):
    entry = db.execute("SELECT * FROM journal_entries WHERE id=?", (eid,)).fetchone()
    if not entry:
        return None
    try:
        tax = json.loads(entry['tax_data'] or '{}') if 'tax_data' in entry.keys() else {}
    except Exception:
        tax = {}
    if not tax:
        return entry
    final_doc_type = (doc_type or entry['tax_doc_type'] or 'invoice').strip()
    doc_no = entry['tax_doc_no'] or next_tax_doc_no(db, final_doc_type, doc_date or entry['date'])
    tax_uuid = entry['tax_uuid'] or tax_uuid_for(entry['voucher_no'], eid)
    db.execute("""
        UPDATE journal_entries
        SET tax_doc_type=?, tax_doc_no=?, tax_uuid=?,
            source_entry_id=COALESCE(?, source_entry_id),
            source_voucher_no=COALESCE(NULLIF(?, ''), source_voucher_no),
            tax_note_reason=COALESCE(NULLIF(?, ''), tax_note_reason)
        WHERE id=?
    """, (final_doc_type, doc_no, tax_uuid, source_entry, source_voucher or '', reason or '', eid))
    return db.execute("SELECT * FROM journal_entries WHERE id=?", (eid,)).fetchone()

def locked_until(db):
    row = db.execute("SELECT locked_until FROM company LIMIT 1").fetchone()
    return (row['locked_until'] if row and row['locked_until'] else '')

def ensure_period_open(db, entry_date):
    lock = locked_until(db)
    if lock and entry_date <= lock:
        raise ValueError(f'Period locked till {lock}. Is date par posting allowed nahi.')

def validate_posting_date(db, entry_date):
    """Back dating is normal accounting work and is allowed, as long as the
    period is still open. Future dating is what must be blocked."""
    try:
        parsed = datetime.date.fromisoformat(str(entry_date))
    except Exception:
        raise ValueError('Entry date ghalat hai. Format YYYY-MM-DD hona chahiye.')
    today = datetime.date.today()
    if parsed > today:
        raise ValueError(f'Future date posting allowed nahi. Aaj ki date {today.isoformat()} ya us se pehle ki date use karein.')
    ensure_period_open(db, parsed.isoformat())
    return parsed.isoformat()

def get_or_create_account(db, name, acc_type=None):
    if account_name_suggests_bank(name):
        err = bank_typo_or_invalid_error(db, name)
        if err:
            raise ValueError(err)
        name = resolve_bank_account_name(db, name)
    row = db.execute("SELECT id FROM accounts WHERE name=?", (name,)).fetchone()
    if row:
        if acc_type:
            db.execute("UPDATE accounts SET type=? WHERE id=? AND (is_system=0 OR is_system IS NULL)", (acc_type, row['id']))
        if acc_type == 'Asset' and name_suggests_cash_bank(name):
            db.execute("UPDATE accounts SET cash_bank=1 WHERE id=?", (row['id'],))
        return row['id']
    if acc_type is None:
        n = name.lower()
        if any(k in n for k in ['expense','salary','rent','utility','depreciation','transport','cost','purchase']):
            acc_type = 'Expense'
        elif any(k in n for k in ['revenue','sales','income']):
            acc_type = 'Income'
        elif any(k in n for k in ['ledger','payable','loan']):
            acc_type = 'Liability'
        elif any(k in n for k in ['equity','capital']):
            acc_type = 'Equity'
        elif any(k in n for k in ['bank','cash']):
            acc_type = 'Asset'
        else:
            acc_type = 'Asset'
    db.execute("INSERT OR IGNORE INTO accounts(name,type) VALUES(?,?)", (name, acc_type))
    new_id = db.execute("SELECT id FROM accounts WHERE name=?", (name,)).fetchone()['id']
    if acc_type == 'Asset' and name_suggests_cash_bank(name):
        db.execute("UPDATE accounts SET cash_bank=1 WHERE id=?", (new_id,))
    return new_id

def name_suggests_cash_bank(name):
    n = str(name or '').lower()
    tokens = [
        'cash','bank','wallet','current account','saving account','alfalah','faysal','askari',
        'allied','hbl','mcb','ubl','meezan','js','bop','nbp','soneri','standard chartered',
        'scb','bankislami','dubai islamic','habib metropolitan','samba','silk'
    ]
    return any(t in n for t in tokens)

def account_name_suggests_bank(name):
    n = str(name or '').lower()
    return n != 'cash in hand' and any(t in n for t in [
        'bank','hbl','mcb','ubl','meezan','js','alfalah','faysal','askari',
        'allied','habib','soneri','bankislami','islami','islamic','scb','nbp'
    ])

def bank_match_key(name):
    n = str(name or '').lower()
    if re.search(r'\b(?:bank\s+)?al\s*habib\b|\balhabib\b', n):
        return 'al habib'
    if re.search(r'\bhabib\s+(?:metro|metropolitan)\b|\bhmb\b', n):
        return 'habib metro'
    if re.search(r'\bhabib\s+bank(?:\s+limited)?\b|\bhbl\b', n):
        return 'hbl'
    n = re.sub(r'\bbank\b', ' ', n)
    n = re.sub(r'[^a-z0-9]+', ' ', n)
    words = [w for w in n.split() if w not in {'the','of','limited','ltd','account'}]
    aliases = {'muslim': 'mcb'}
    words = [aliases.get(w, w) for w in words]
    return ' '.join(words).strip()

def preferred_bank_display_name(raw):
    key = bank_match_key(raw)
    known = {
        'hbl': 'Bank - HBL',
        'mcb': 'Bank - MCB',
        'mcb islamic': 'Bank - MCB Islamic',
        'ubl': 'Bank - UBL',
        'meezan': 'Bank - Meezan',
        'js': 'Bank - JS',
        'al habib': 'Bank AL Habib',
        'habib metro': 'Habib Metro Bank',
        'habib metropolitan': 'Habib Metro Bank',
        'alfalah': 'Bank Alfalah',
        'faysal': 'Faysal Bank',
        'askari': 'Askari Bank',
        'allied': 'Allied Bank',
        'scb': 'Standard Chartered Bank',
        'standard chartered': 'Standard Chartered Bank',
        'bankislami': 'BankIslami',
        'dubai islamic': 'Dubai Islamic Bank',
        'soneri': 'Soneri Bank',
        'bop': 'Bank of Punjab',
        'punjab': 'Bank of Punjab',
        'nbp': 'National Bank of Pakistan',
        'national': 'National Bank of Pakistan',
    }
    if key in known:
        return known[key]
    words = [w.upper() if len(w) <= 3 else w.capitalize() for w in key.split()]
    return 'Bank - ' + ' '.join(words) if words else str(raw or '').strip()

def resolve_bank_name_from_list(raw, bank_names=None):
    raw_key = bank_match_key(raw)
    if not raw_key:
        return str(raw or '').strip()
    for existing in sorted(bank_names or [], key=lambda n: len(str(n)), reverse=True):
        existing_key = bank_match_key(existing)
        if existing_key and existing_key == raw_key:
            return existing
    return preferred_bank_display_name(raw)

def resolve_bank_account_name(db, raw):
    return resolve_bank_name_from_list(raw, bank_account_names(db))

def bank_similarity(raw, existing):
    return name_sim(bank_match_key(raw), bank_match_key(existing))

def bank_typo_or_invalid_error(db, name):
    name = (name or '').strip()
    if not name or name == 'Cash in Hand':
        return None
    bank_names = bank_account_names(db)
    if any(bank_match_key(name) == bank_match_key(existing) for existing in bank_names):
        return None
    bad_words = {
        'amount','rs','rupees','lac','lakh','payment','receipt','receive','received',
        'paid','from','to','se','ko','ma','mein','me','trader','customer','vendor','ledger'
    }
    key_words = set(bank_match_key(name).split())
    if key_words & bad_words:
        return f'Bank name clear nahi hai: "{name}". Existing bank select/likhein, ya agar naya bank hai to clear full name likhein.'
    best = None
    best_score = 0
    for existing in bank_names:
        score = bank_similarity(name, existing)
        if score > best_score:
            best, best_score = existing, score
    if best and 0.80 <= best_score < 1:
        return f'Similar bank account already exists: "{best}". Agar yehi bank hai to exact name "{best}" select/likhein. Agar naya bank hai to clear different full bank name likhein.'
    return None

def bank_precheck(db, txn):
    bank_names = set(bank_account_names(db) + ['Cash in Hand'])
    names = []
    if txn.get('bank_name'):
        names.append(txn.get('bank_name'))
    for line in txn.get('journal_lines') or []:
        acc = line.get('account')
        if account_name_suggests_bank(acc) or name_suggests_cash_bank(acc):
            names.append(acc)
    for name in names:
        if name in bank_names:
            continue
        err = bank_typo_or_invalid_error(db, name)
        if err:
            return err
    return None

def bank_account_rows(db):
    return db.execute("""
        SELECT id,name,balance
        FROM accounts
        WHERE type='Asset' AND (cash_bank=1 OR name='Cash in Hand' OR name LIKE 'Bank -%' OR lower(name) LIKE '%bank%')
        ORDER BY CASE WHEN name='Cash in Hand' THEN 1 ELSE 0 END, name
    """).fetchall()

def bank_account_names(db):
    return [r['name'] for r in bank_account_rows(db) if r['name'] != 'Cash in Hand']

def account_type_for_line(account_name, txn):
    name = str(account_name or '')
    if name.endswith(' Ledger'):
        ptype = (txn.get('party_type') or '').lower()
        if ptype == 'customer':
            return 'Asset'
        if ptype == 'vendor':
            return 'Liability'
    if name == 'Stock / Inventory':
        return 'Asset'
    return None

def normalise_entry_lines(txn):
    lines = list(txn.get('journal_lines') or [])
    txn_type = txn.get('type','')
    has_stock_items = bool(transaction_stock_items(txn))
    if txn_type == 'purchase' and has_stock_items and not (txn.get('tax_enabled') or txn.get('apply_tax') or txn.get('tax_summary')):
        total = float(txn.get('total') or 0)
        via = str(txn.get('via') or 'credit')
        bank_name = txn.get('bank_name')
        party = (txn.get('party') or '').strip()
        if bank_name:
            credit_acc = bank_name
        elif 'cash' in via:
            credit_acc = 'Cash in Hand'
        elif 'hbl' in via:
            credit_acc = 'Bank - HBL'
        elif 'mcb' in via:
            credit_acc = 'Bank - MCB'
        elif 'ubl' in via:
            credit_acc = 'Bank - UBL'
        elif 'meezan' in via:
            credit_acc = 'Bank - Meezan'
        elif 'js' in via:
            credit_acc = 'Bank - JS'
        else:
            credit_acc = party + ' Ledger' if party else 'Accounts Payable'
        lines = [
            {'account':'Stock / Inventory','debit':total,'credit':0},
            {'account':credit_acc,'debit':0,'credit':total}
        ]
    return lines

def transaction_stock_items(txn):
    if txn.get('type') not in ('purchase', 'sale'):
        return []
    if txn.get('service_name') or txn.get('is_service_sale'):
        return []
    raw_items = txn.get('items')
    if isinstance(raw_items, list) and raw_items:
        out = []
        for row in raw_items:
            if not isinstance(row, dict):
                continue
            name = str(row.get('item') or row.get('name') or row.get('item_name') or '').strip()
            qty = parse_num(row.get('qty'))
            rate = parse_num(row.get('rate'))
            total = parse_num(row.get('total')) or round(qty * rate, 2)
            sale_rate = parse_num(row.get('sale_rate'))
            unit = str(row.get('unit') or txn.get('unit') or 'units').strip() or 'units'
            if name and qty > 0:
                out.append({
                    'item': name, 'qty': qty, 'rate': rate, 'sale_rate': sale_rate,
                    'total': total, 'unit': unit,
                    'sales_tax_rate': parse_num(row.get('sales_tax_rate')) or parse_num(txn.get('sales_tax_rate')),
                    'wht_sale_rate': parse_num(row.get('wht_sale_rate')) or parse_num(txn.get('wht_sale_rate')),
                    'wht_purchase_rate': parse_num(row.get('wht_purchase_rate')) or parse_num(txn.get('wht_purchase_rate')),
                    'fed_rate': parse_num(row.get('fed_rate')) or parse_num(txn.get('fed_rate')),
                })
        return out
    if txn.get('item') and txn.get('qty'):
        qty = parse_num(txn.get('qty'))
        rate = parse_num(txn.get('rate'))
        total = parse_num(txn.get('total')) or round(qty * rate, 2)
        if qty > 0:
            return [{
                'item': txn.get('item'), 'qty': qty, 'rate': rate,
                'total': total, 'unit': txn.get('unit') or 'units',
                'sales_tax_rate': parse_num(txn.get('sales_tax_rate')),
                'wht_sale_rate': parse_num(txn.get('wht_sale_rate')),
                'wht_purchase_rate': parse_num(txn.get('wht_purchase_rate')),
                'fed_rate': parse_num(txn.get('fed_rate')),
            }]
    return []

def selected_item_description(txn):
    if txn.get('type') not in ('purchase','sale'):
        return txn.get('description','')
    items = transaction_stock_items(txn)
    if not items:
        return txn.get('description','')
    prefix = 'Purchase' if txn.get('type') == 'purchase' else 'Sale'
    detail = ', '.join(
        f"{row.get('item')} {float(row.get('qty') or 0):g} {row.get('unit') or 'units'} @Rs.{float(row.get('rate') or 0):,.0f}"
        for row in items
    )
    return f"{prefix} {detail}".strip()

def party_looks_like_selected_item(txn):
    if txn.get('type') != 'sale':
        return False
    party = str(txn.get('party') or '').strip()
    original = str(txn.get('_original_item_name') or '').strip()
    if not party or not original:
        return False
    party_norm = norm_item_name(party)
    item_norm = norm_item_name(original)
    party_words = set(party_norm.split())
    item_words = [w for w in item_norm.split() if len(w) > 2]
    party_suffixes = {'trader','store','customer','enterprises','enterprise','company','shop','mart','client'}
    if party_words & party_suffixes:
        return False
    # Only an exact match is safe here. The old 70%-word-overlap rule silently
    # turned real credit sales into cash sales and wiped the receivable.
    return party_norm == item_norm

def sync_transaction_items(txn):
    items = transaction_stock_items(txn)
    if not items:
        return txn
    total = round(sum(float(i.get('total') or 0) for i in items), 2)
    if total > 0:
        txn['total'] = total
    if len(items) > 1 or isinstance(txn.get('items'), list):
        txn['items'] = items
    first = items[0]
    txn['item'] = first['item']
    txn['qty'] = first['qty']
    txn['rate'] = first['rate']
    txn['unit'] = first.get('unit') or 'units'
    return txn

def normalise_transaction_bank_accounts(db, txn):
    bank_names = bank_account_names(db)
    if txn.get('force_new_bank'):
        forced = []
        if txn.get('bank_name'):
            forced.append(txn.get('bank_name'))
        for line in txn.get('journal_lines') or []:
            acc = line.get('account')
            if account_name_suggests_bank(acc) or name_suggests_cash_bank(acc):
                forced.append(acc)
        for name in forced:
            name = (name or '').strip()
            if name and name != 'Cash in Hand' and not any(bank_match_key(name) == bank_match_key(existing) for existing in bank_names):
                db.execute("INSERT OR IGNORE INTO accounts(name,type,cash_bank) VALUES(?,?,1)", (name, 'Asset'))
        bank_names = bank_account_names(db)
    bank_name = txn.get('bank_name')
    if bank_name:
        err = bank_typo_or_invalid_error(db, bank_name)
        if err:
            raise ValueError(err)
        txn['bank_name'] = resolve_bank_name_from_list(bank_name, bank_names)
    via = str(txn.get('via') or '').lower()
    if not txn.get('bank_name') and via.startswith('bank-'):
        txn['bank_name'] = resolve_bank_name_from_list(via.replace('bank-', ''), bank_names)
    for line in txn.get('journal_lines') or []:
        account = line.get('account')
        if account_name_suggests_bank(account):
            err = bank_typo_or_invalid_error(db, account)
            if err:
                raise ValueError(err)
            line['account'] = resolve_bank_name_from_list(account, bank_names)
    return txn

def enforce_qty_rate_total(txn):
    if txn.get('type') not in ('purchase', 'sale'):
        return txn
    items = transaction_stock_items(txn)
    if len(items) > 1 or isinstance(txn.get('items'), list):
        txn = sync_transaction_items(txn)
        expected = float(txn.get('total') or 0)
        for line in txn.get('journal_lines') or []:
            if float(line.get('debit', 0) or 0) > 0:
                line['debit'] = expected
            if float(line.get('credit', 0) or 0) > 0:
                line['credit'] = expected
        return txn
    qty = float(txn.get('qty') or 0)
    rate = float(txn.get('rate') or 0)
    if qty <= 0 or rate <= 0:
        return txn
    expected = round(qty * rate, 2)
    txn['total'] = expected
    for line in txn.get('journal_lines') or []:
        if float(line.get('debit', 0) or 0) > 0:
            line['debit'] = expected
        if float(line.get('credit', 0) or 0) > 0:
            line['credit'] = expected
    return txn

def stock_precheck(db, txn):
    items = transaction_stock_items(txn)
    if txn.get('type') != 'sale' or not items:
        return None
    for row in items:
        if bad_item_name(row.get('item')):
            return f'Product name clear nahi hai: "{row.get("item")}". Sale se pehle exact stock item likhein.'
        item, score = find_best_stock_item(db, row.get('item'))
        if item and score >= 0.995:
            row['item'] = item['name']
        elif item and score >= 0.88:
            return f'Similar stock item already exists: "{item["name"]}". Agar yehi item hai to exact name "{item["name"]}" select/likhein. Sale ke liye similar name auto-post nahi hoga.'
        else:
            item = None
        qty = float(row.get('qty') or 0)
        available = float(item['qty_on_hand'] or 0) if item else 0
        if not item or available < qty:
            return f'Stock insufficient! {row.get("item")} available: {available}, required: {qty}'
    if len(items) > 1:
        txn['items'] = items
        txn['item'], txn['qty'], txn['rate'], txn['unit'] = items[0]['item'], items[0]['qty'], items[0]['rate'], items[0].get('unit') or 'units'
    return None

def purchase_stock_precheck(db, txn):
    items = transaction_stock_items(txn)
    if txn.get('type') != 'purchase' or not items:
        return None
    if txn.get('force_new_item'):
        return None
    for row in items:
        if bad_item_name(row.get('item')):
            return f'Product name clear nahi hai: "{row.get("item")}". Purchase se pehle exact stock item likhein.'
        item, score = find_best_stock_item(db, row.get('item'))
        if item and score >= 0.995:
            row['item'] = item['name']
        elif item and score >= 0.88:
            return f'Similar stock item already exists: "{item["name"]}". Agar yehi item hai to exact name "{item["name"]}" likhein. Agar naya model/item hai to name clearly different likhein.'
    if len(items) > 1:
        txn['items'] = items
        txn['item'], txn['qty'], txn['rate'], txn['unit'] = items[0]['item'], items[0]['qty'], items[0]['rate'], items[0].get('unit') or 'units'
    return None

def tax_rate_for_item(db, name, field, default=0):
    item = find_item_by_name(db, name) if name else None
    if item and field in item.keys():
        return float(item[field] or 0)
    return float(default or 0)

def item_tax_inclusive(db, name):
    item = find_item_by_name(db, name) if name else None
    return bool(item and 'tax_inclusive' in item.keys() and int(item['tax_inclusive'] or 0))

def tax_rule_rate(db, code, default=0):
    row = db.execute("SELECT rate FROM tax_rules WHERE code=? AND active=1 LIMIT 1", (code,)).fetchone()
    return float(row['rate'] or 0) if row else float(default or 0)

def account_period_net(db, account_name, frm, to):
    row = db.execute("""
        SELECT COALESCE(SUM(jl.debit-jl.credit),0) AS v
        FROM journal_lines jl
        JOIN journal_entries je ON jl.entry_id=je.id
        WHERE je.status='posted' AND jl.account_name=? AND je.date BETWEEN ? AND ?
    """, (account_name, frm, to)).fetchone()
    return float(row['v'] or 0) if row else 0.0

def profit_loss_income_tax_adjustment(db, frm, to, profit_before_tax, turnover):
    taxable_profit = max(float(profit_before_tax or 0), 0.0)
    turnover = max(float(turnover or 0), 0.0)
    profit_rate = tax_rule_rate(db, 'income_tax_profit_rate', 0)
    min_turnover_rate = tax_rule_rate(db, 'minimum_tax_turnover_rate', 0)
    super_tax_rate = tax_rule_rate(db, 'super_tax_rate', 0)
    normal_tax = round(taxable_profit * profit_rate / 100.0, 2)
    minimum_tax = round(turnover * min_turnover_rate / 100.0, 2)
    super_tax = round(taxable_profit * super_tax_rate / 100.0, 2)
    base_income_tax = max(normal_tax, minimum_tax)
    provision = round(base_income_tax + super_tax, 2)
    wht_receivable = max(account_period_net(db, 'WHT Receivable', frm, to), 0.0)
    advance_income_tax = max(account_period_net(db, 'Advance Income Tax', frm, to), 0.0)
    wht_payable = max(-account_period_net(db, 'WHT Payable', frm, to), 0.0)
    posted_income_tax_expense = max(account_period_net(db, 'Income Tax Expense', frm, to), 0.0)
    tax_credit = round(wht_receivable + advance_income_tax, 2)
    net_payable = round(provision - tax_credit, 2)
    warnings = []
    if taxable_profit > 0 and profit_rate <= 0:
        warnings.append('Income tax profit rate is 0%. Configure the applicable Pakistan income tax rate in Tax / FBR rules before relying on final P&L tax.')
    if min_turnover_rate <= 0:
        warnings.append('Minimum turnover tax rate is 0%. Configure it only if applicable to this business/tax year.')
    return {
        'profit_before_tax': round(float(profit_before_tax or 0), 2),
        'taxable_profit': round(taxable_profit, 2),
        'turnover': round(turnover, 2),
        'profit_tax_rate': profit_rate,
        'minimum_turnover_tax_rate': min_turnover_rate,
        'super_tax_rate': super_tax_rate,
        'normal_income_tax': normal_tax,
        'minimum_turnover_tax': minimum_tax,
        'super_tax': super_tax,
        'income_tax_provision': provision,
        'wht_receivable_credit': round(wht_receivable, 2),
        'advance_income_tax_credit': round(advance_income_tax, 2),
        'total_advance_tax_credit': tax_credit,
        'wht_payable_liability': round(wht_payable, 2),
        'posted_income_tax_expense': round(posted_income_tax_expense, 2),
        'net_income_tax_payable': net_payable,
        'income_tax_refundable': round(abs(net_payable), 2) if net_payable < 0 else 0,
        'profit_after_tax': round(float(profit_before_tax or 0) - provision, 2),
        'basis': 'Normal profit tax or minimum turnover tax, whichever is higher, plus configured additional/super tax. WHT Receivable and Advance Income Tax are shown as credits against payable.',
        'warnings': warnings
    }

def tax_requested_from_text(text):
    t = normalize_words(text)
    if re.search(r'\b(?:without|no|not|exclude|excluding|tax\s*free|baghair|bghair|nahi|nahin)\s+(?:tax|gst|sales\s+tax)\b', t):
        return False
    if re.search(r'\b(?:tax|gst|sales\s+tax)\s+(?:nahi|nahin|exclude|excluding|free)\b', t):
        return False
    return bool(re.search(r'\b(?:with\s+tax|tax\s+wali|tax\s+ke\s+sath|tax\s+k\s+sath|sales\s+tax|gst|st\s*\d|withholding\s+tax|withholding|wht|income\s+tax|taxed|taxable|inclusive\s+tax|tax\s+included|including\s+tax|tax\s+include)\b', t))

def tax_inclusive_from_text(text):
    t = normalize_words(text)
    return bool(re.search(r'\b(?:tax\s+included|tax\s+include|including\s+tax|inclusive\s+tax|tax\s+inclusive|gross\s+with\s+tax)\b', t))

def extract_tax_rates_from_text(text):
    t = normalize_words(text)
    rates = {}
    pct = r'(\d+(?:\.\d+)?)\s*%?'
    gst_patterns = [
        rf'\b(?:gst|sales\s+tax|st)\s*(?:@|at|rate)?\s*{pct}',
        rf'{pct}\s*(?:gst|sales\s+tax|st)\b',
    ]
    wht_patterns = [
        rf'\b(?:withholding\s+tax|withholding|wht|income\s+tax)\s*(?:@|at|rate)?\s*{pct}',
        rf'{pct}\s*(?:withholding\s+tax|withholding|wht|income\s+tax)\b',
    ]
    fed_patterns = [
        rf'\b(?:fed)\s*(?:@|at|rate)?\s*{pct}',
        rf'{pct}\s*(?:fed)\b',
    ]
    for pat in gst_patterns:
        m = re.search(pat, t)
        if m:
            rates['sales_tax_rate'] = parse_num(m.group(1))
            break
    for pat in wht_patterns:
        m = re.search(pat, t)
        if m:
            rates['wht_rate'] = parse_num(m.group(1))
            break
    for pat in fed_patterns:
        m = re.search(pat, t)
        if m:
            rates['fed_rate'] = parse_num(m.group(1))
            break
    return rates

def item_tax_category(db, name):
    item = find_item_by_name(db, name) if name else None
    return (item['tax_category'] if item and 'tax_category' in item.keys() else 'standard') or 'standard'

def party_by_name(db, name):
    name = (name or '').strip()
    if not name:
        return None
    return db.execute("SELECT * FROM parties WHERE lower(name)=lower(?) LIMIT 1", (name,)).fetchone()

def tax_validation_warnings(db, txn, summary):
    warnings = []
    if not summary or txn.get('type') not in ('sale','purchase'):
        return warnings
    party_name = (txn.get('party') or '').strip()
    party = party_by_name(db, party_name)
    txn_type = txn.get('type')
    if party_name and not party:
        warnings.append(f'Party tax profile missing: {party_name}. Add NTN/STRN/CNIC and filer status before filing.')
    if party:
        if not (party['ntn'] or party['cnic']):
            warnings.append(f'{party["name"]}: NTN/CNIC missing.')
        if int(party['sales_tax_registered'] or 0) and not party['strn']:
            warnings.append(f'{party["name"]}: sales tax registered marked, but STRN missing.')
        if txn_type == 'sale' and summary.get('sales_tax',0) > 0 and not int(party['sales_tax_registered'] or 0):
            warnings.append(f'{party["name"]}: sale has sales tax but party is not marked sales-tax registered.')
        if int(party['wht_applicable'] or 0) and float(summary.get('wht_amount') or 0) <= 0:
            warnings.append(f'{party["name"]}: WHT applicable is marked, but WHT amount is zero.')
    for line in summary.get('lines') or []:
        cat = (line.get('category') or '').lower()
        st_rate = float(line.get('sales_tax_rate') or 0)
        item_name = line.get('item') or 'Line item'
        if cat == 'standard' and st_rate <= 0:
            warnings.append(f'{item_name}: category is Standard Taxable but sales tax rate is 0%.')
        if cat == 'service':
            if st_rate <= 0:
                warnings.append(f'{item_name}: service tax rate is 0%. Configure province-wise service tax before filing.')
            if party and not (party['province'] or '').strip():
                warnings.append(f'{party["name"]}: province missing for service tax check.')
        if cat in ('exempt','zero','zero_rated','no_tax') and st_rate > 0:
            warnings.append(f'{item_name}: {cat} category should normally have 0% sales tax.')
    if float(summary.get('fed') or 0) > 0 and not tax_rule_rate(db, 'fed_default', 0):
        warnings.append('FED amount exists; verify FED rule/section before filing.')
    return warnings

def calculate_tax_summary(db, txn):
    if not (txn.get('tax_enabled') or txn.get('apply_tax') or txn.get('tax_summary')):
        return txn.get('tax_summary') or None
    existing_summary = txn.get('tax_summary')
    if isinstance(existing_summary, dict) and existing_summary.get('enabled') and existing_summary.get('gross_invoice') is not None:
        return existing_summary
    txn_type = txn.get('type')
    if txn_type not in ('sale','purchase'):
        return None
    lines = transaction_stock_items(txn)
    if not lines and txn.get('service_name'):
        qty = parse_num(txn.get('service_qty')) or 1
        total = parse_num(txn.get('total'))
        rate = parse_num(txn.get('service_rate')) or (total / qty if qty else total)
        lines = [{
            'item': txn.get('service_name') or 'Service', 'qty': qty, 'rate': rate,
            'total': total, 'unit': 'service', 'tax_category': 'service',
            'sales_tax_rate': parse_num(txn.get('sales_tax_rate')),
            'fed_rate': parse_num(txn.get('fed_rate')),
        }]
    if not lines:
        base_total = parse_num(txn.get('total'))
        lines = [{
            'item': txn.get('item') or txn.get('description') or 'Taxable Amount',
            'qty': 1, 'rate': base_total, 'total': base_total, 'unit': 'amount',
            'sales_tax_rate': parse_num(txn.get('sales_tax_rate')),
            'fed_rate': parse_num(txn.get('fed_rate')),
        }]

    tax_inclusive = bool(txn.get('tax_inclusive')) or any(item_tax_inclusive(db, row.get('item')) for row in lines)
    sales_tax_total = 0.0
    fed_total = 0.0
    base_total = 0.0
    out_lines = []
    for row in lines:
        gross_line = parse_num(row.get('total')) or (parse_num(row.get('qty')) * parse_num(row.get('rate')))
        cat = (row.get('tax_category') or item_tax_category(db, row.get('item')) or 'standard').lower()
        st_rate = parse_num(row.get('sales_tax_rate'))
        if st_rate <= 0 and cat == 'service':
            st_rate = tax_rule_rate(db, 'services_default', 0)
        elif st_rate <= 0 and cat not in ('exempt','zero','zero_rated','no_tax'):
            st_rate = tax_rate_for_item(db, row.get('item'), 'sales_tax_rate', tax_rule_rate(db, 'standard_sales_tax', 18))
        if cat in ('exempt','zero','zero_rated','no_tax'):
            st_rate = 0
        fed_rate = parse_num(row.get('fed_rate')) or tax_rate_for_item(db, row.get('item'), 'fed_rate', 0)
        combined = (st_rate + fed_rate) / 100.0
        base = gross_line / (1 + combined) if tax_inclusive and combined > 0 else gross_line
        st = round(base * st_rate / 100.0, 2)
        fed = round(base * fed_rate / 100.0, 2)
        base_total += base
        sales_tax_total += st
        fed_total += fed
        out_lines.append({
            'item': row.get('item'), 'category': cat, 'base': round(base,2),
            'sales_tax_rate': st_rate, 'sales_tax': st,
            'fed_rate': fed_rate, 'fed': fed
        })
    base_total = round(base_total, 2)
    sales_tax_total = round(sales_tax_total, 2)
    fed_total = round(fed_total, 2)
    gross_invoice = round(base_total + sales_tax_total + fed_total, 2)

    if txn_type == 'sale':
        wht_rate = parse_num(txn.get('wht_rate')) or max([tax_rate_for_item(db, x.get('item'), 'wht_sale_rate', 0) for x in lines] or [0]) or tax_rule_rate(db, 'wht_receivable_default', 0)
        wht_account = 'WHT Receivable'
        sales_tax_account = 'Output Sales Tax Payable'
    else:
        wht_rate = parse_num(txn.get('wht_rate')) or max([tax_rate_for_item(db, x.get('item'), 'wht_purchase_rate', 0) for x in lines] or [0]) or tax_rule_rate(db, 'wht_payable_default', 0)
        wht_account = 'WHT Payable'
        sales_tax_account = 'Input Sales Tax Receivable'
    wht_amount = round(base_total * wht_rate / 100.0, 2)
    summary = {
        'enabled': True,
        'basis': 'inclusive' if tax_inclusive else 'exclusive',
        'base_amount': base_total,
        'sales_tax': sales_tax_total,
        'fed': fed_total,
        'gross_invoice': gross_invoice,
        'wht_rate': wht_rate,
        'wht_amount': wht_amount,
        'net_payable': round(gross_invoice - wht_amount, 2),
        'sales_tax_account': sales_tax_account,
        'wht_account': wht_account,
        'fed_account': 'FED Payable',
        'lines': out_lines
    }
    summary['warnings'] = tax_validation_warnings(db, txn, summary)
    return summary

def apply_tax_to_transaction(db, txn):
    summary = calculate_tax_summary(db, txn)
    if not summary:
        return txn
    txn['tax_summary'] = summary
    txn_type = txn.get('type')
    party = (txn.get('party') or '').strip()
    via = str(txn.get('via') or 'credit')
    bank_name = txn.get('bank_name')
    cash_bank = bank_name or ('Cash in Hand' if 'cash' in via else None)
    if txn_type == 'sale':
        debit_acc = cash_bank if cash_bank and via != 'credit' else (party + ' Ledger' if party else 'Cash in Hand')
        lines = [{'account': debit_acc, 'debit': summary['net_payable'], 'credit': 0}]
        if summary['wht_amount'] > 0:
            lines.append({'account': summary['wht_account'], 'debit': summary['wht_amount'], 'credit': 0})
        lines.append({'account': 'Sales Revenue', 'debit': 0, 'credit': summary['base_amount']})
        if summary['sales_tax'] > 0:
            lines.append({'account': summary['sales_tax_account'], 'debit': 0, 'credit': summary['sales_tax']})
        if summary['fed'] > 0:
            lines.append({'account': summary['fed_account'], 'debit': 0, 'credit': summary['fed']})
        txn['journal_lines'] = lines
        txn['total'] = summary['gross_invoice']
    elif txn_type == 'purchase':
        credit_acc = cash_bank or (party + ' Ledger' if party else 'Cash in Hand')
        debit_acc = 'Stock / Inventory' if transaction_stock_items(txn) else 'Purchase / COGS'
        lines = [{'account': debit_acc, 'debit': summary['base_amount'], 'credit': 0}]
        if summary['sales_tax'] > 0:
            lines.append({'account': summary['sales_tax_account'], 'debit': summary['sales_tax'], 'credit': 0})
        if summary['fed'] > 0:
            # FED is not recoverable, so it forms part of the cost of what was bought.
            lines.append({'account': debit_acc, 'debit': summary['fed'], 'credit': 0})
        lines.append({'account': credit_acc, 'debit': 0, 'credit': summary['net_payable']})
        if summary['wht_amount'] > 0:
            lines.append({'account': summary['wht_account'], 'debit': 0, 'credit': summary['wht_amount']})
        txn['journal_lines'] = lines
        txn['total'] = summary['gross_invoice']
    return txn

def apply_tax_preview_if_requested(db, parsed, source_text=''):
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') not in ('sale','purchase'):
        return parsed
    wants_tax = bool(txn.get('tax_enabled') or txn.get('apply_tax') or txn.get('tax_summary') or tax_requested_from_text(source_text))
    if not wants_tax:
        return parsed
    txn['tax_enabled'] = True
    for key, value in extract_tax_rates_from_text(source_text).items():
        if value > 0:
            txn[key] = value
            if key == 'sales_tax_rate':
                for row in txn.get('items') or []:
                    if isinstance(row, dict) and not parse_num(row.get('sales_tax_rate')):
                        row['sales_tax_rate'] = value
            if key == 'fed_rate':
                for row in txn.get('items') or []:
                    if isinstance(row, dict) and not parse_num(row.get('fed_rate')):
                        row['fed_rate'] = value
    if tax_inclusive_from_text(source_text):
        txn['tax_inclusive'] = True
    txn = sync_transaction_items(txn)
    txn = apply_tax_to_transaction(db, txn)
    parsed['transaction'] = txn
    return parsed

def tax_base_rate_for_item(txn, item_name, qty, fallback_rate):
    try:
        summary = txn.get('tax_summary') or {}
        lines = summary.get('lines') or []
        match = next((l for l in lines if str(l.get('item') or '').strip().lower() == str(item_name or '').strip().lower()), None)
        if not match and len(lines) == 1:
            match = lines[0]
        if match and float(qty or 0) > 0:
            return round(float(match.get('base') or 0) / float(qty), 6)
    except Exception:
        pass
    return float(fallback_rate or 0)

def party_balance_delta(txn_type, total, party_name, lines):
    if not party_name or str(party_name).lower() in ('null','none','walk-in','walking'):
        return 0
    party_ledger = f"{party_name} Ledger"
    if txn_type == 'purchase':
        return total if any(l.get('account') == party_ledger and float(l.get('credit',0) or 0) > 0 for l in lines) else 0
    if txn_type == 'sale':
        return total if any(l.get('account') == party_ledger and float(l.get('debit',0) or 0) > 0 for l in lines) else 0
    if txn_type == 'payment':
        return -total
    if txn_type == 'receipt':
        return -total
    return 0

def find_best_party(db, party_name):
    name = str(party_name or '').strip()
    if not name or name.lower() in ('null','none','walk-in','walking'):
        return None, 0
    exact = db.execute("SELECT * FROM parties WHERE lower(name)=lower(?)", (name,)).fetchone()
    if exact:
        return exact, 1.0
    best = None
    best_score = 0
    for row in db.execute("SELECT * FROM parties").fetchall():
        score = name_sim(name, row['name'])
        if score > best_score:
            best, best_score = row, score
    return best, best_score

def party_precheck(db, txn):
    if txn.get('force_new_party'):
        return None
    if txn.get('type') not in ('purchase','sale','payment','receipt') or not txn.get('party'):
        return None
    if txn.get('force_party_confirmed'):
        party, score = find_best_party(db, txn.get('party'))
        if party and score >= 0.995:
            old_party = txn.get('party')
            txn['party'] = party['name']
            ledger_old = f'{old_party} Ledger'
            ledger_new = f'{party["name"]} Ledger'
            txn['journal_lines'] = [
                {**line, 'account': ledger_new if line.get('account') == ledger_old else line.get('account')}
                for line in (txn.get('journal_lines') or [])
            ]
        return None
    party, score = find_best_party(db, txn.get('party'))
    if party and score >= 0.995:
        if txn.get('_strict_party_review'):
            ambiguous = []
            for row in db.execute("SELECT * FROM parties WHERE id<>?", (party['id'],)).fetchall():
                other_score = name_sim(txn.get('party'), row['name'])
                if 0.90 <= other_score < 1:
                    ambiguous.append(row['name'])
            if ambiguous:
                return f'Similar party ledger already exists: "{ambiguous[0]}" near "{party["name"]}". Existing party select karein ya confirm karein ke "{txn.get("party")}" new party hai.'
        old_party = txn.get('party')
        txn['party'] = party['name']
        ledger_old = f'{old_party} Ledger'
        ledger_new = f'{party["name"]} Ledger'
        txn['journal_lines'] = [
            {**line, 'account': ledger_new if line.get('account') == ledger_old else line.get('account')}
            for line in (txn.get('journal_lines') or [])
        ]
    elif party and score >= 0.88:
        return f'Similar party ledger already exists: "{party["name"]}". Existing party select karein ya confirm karein ke "{txn.get("party")}" new party hai.'
    return None

def name_sim(a, b):
    a, b = str(a or '').lower().strip(), str(b or '').lower().strip()
    if not a or not b: return 0.0
    if a == b: return 1.0
    # Containment only counts as a near-match when the names are close in
    # length. Otherwise "Chair" blocked "Office Chair Executive" from ever
    # being created as its own item.
    if a in b or b in a:
        ratio = min(len(a), len(b)) / max(len(a), len(b), 1)
        if ratio >= 0.80:
            return 0.95
    compact_a = a.replace(' ','')
    compact_b = b.replace(' ','')
    seq = difflib.SequenceMatcher(None, compact_a, compact_b).ratio()
    shorter = min(len(compact_a), len(compact_b))
    prefix = sum(1 for i in range(shorter) if compact_a[i] == compact_b[i]) / max(len(compact_a), len(compact_b), 1)
    return max(seq, prefix)

def norm_item_name(name):
    n = re.sub(r'[^a-z0-9]+', ' ', str(name or '').lower()).strip()
    words = []
    for w in n.split():
        if len(w) > 3 and w.endswith('s'):
            w = w[:-1]
        words.append(w)
    return ' '.join(words)

def find_item_by_name(db, item_name):
    raw = str(item_name or '').strip().lower()
    for row in db.execute("SELECT * FROM items WHERE is_service=0").fetchall():
        if str(row['name'] or '').strip().lower() == raw:
            return row
    return None

def find_best_stock_item(db, item_name):
    key = norm_item_name(item_name)
    if not key:
        return None, 0
    exact = find_item_by_name(db, item_name)
    if exact:
        return exact, 1.0
    best = None
    best_score = 0
    for row in db.execute("SELECT * FROM items WHERE is_service=0").fetchall():
        other_key = norm_item_name(row['name'])
        score = 0.95 if key and key == other_key else name_sim(key, other_key)
        if score > best_score:
            best, best_score = row, score
    return best, best_score

def canonicalize_sale_item(db, txn):
    if txn.get('type') != 'sale' or not txn.get('item') or bad_item_name(txn.get('item')):
        return txn
    item, score = find_best_stock_item(db, txn.get('item'))
    if item and score >= 0.995:
        txn['item'] = item['name']
    return txn

def canonicalize_purchase_item(db, txn):
    if txn.get('type') != 'purchase' or not txn.get('item') or bad_item_name(txn.get('item')):
        return txn
    item, score = find_best_stock_item(db, txn.get('item'))
    if item and score >= 0.995:
        txn['item'] = item['name']
    return txn

def stock_item_suggestions(db, limit=8):
    rows = db.execute("""
        SELECT name, qty_on_hand
        FROM items
        WHERE is_service=0 AND qty_on_hand > 0
        ORDER BY name
        LIMIT ?
    """, (limit,)).fetchall()
    return [f"{r['name']} ({float(r['qty_on_hand'] or 0):g})" for r in rows]

def company_is_services_business(db):
    row = db.execute("SELECT business_types FROM company LIMIT 1").fetchone()
    try:
        types = json.loads(row['business_types'] or '[]') if row else []
    except Exception:
        types = []
    return 'services' in types and not any(t in types for t in ['trading','retail','restaurant','manufacturing'])

def normalize_service_sale(parsed, is_services=False):
    txn = (parsed or {}).get('transaction') or {}
    if not is_services or txn.get('type') != 'sale':
        return parsed
    item_name = str(txn.get('item') or '').strip()
    service_name = str(txn.get('service_name') or txn.get('service') or '').strip()
    service_words = ['service','consult','design','development','repair','maintenance','fee','fees','charges','commission','labor','labour','installation','support','subscription']
    looks_service = bool(service_name) or not item_name or any(w in item_name.lower() for w in service_words)
    if not looks_service:
        return parsed
    service_name = service_name or item_name or (txn.get('description') or 'Service')
    txn['service_name'] = service_name
    txn['service_qty'] = txn.get('service_qty') or txn.get('qty')
    txn['service_rate'] = txn.get('service_rate') or txn.get('rate')
    txn['is_service_sale'] = True
    txn['item'] = None
    txn['items'] = []
    txn['qty'] = None
    txn['rate'] = None
    txn['unit'] = None
    total = float(txn.get('total') or 0)
    party = (txn.get('party') or '').strip()
    via = str(txn.get('via') or 'credit')
    bank_name = txn.get('bank_name')
    if total > 0:
        if bank_name:
            debit_acc = bank_name
        elif 'cash' in via:
            debit_acc = 'Cash in Hand'
        elif 'credit' in via:
            debit_acc = party + ' Ledger' if party else 'Cash in Hand'
        else:
            debit_acc = bank_name or 'Cash in Hand'
        txn['journal_lines'] = [
            {'account': debit_acc, 'debit': total, 'credit': 0},
            {'account': 'Sales Revenue', 'debit': 0, 'credit': total}
        ]
    parsed['transaction'] = txn
    return parsed

def add_sale_stock_clarification_if_needed(db, parsed, english=True):
    if (parsed or {}).get('clarification_needed'):
        return parsed
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') != 'sale':
        return parsed
    if txn.get('service_name') or txn.get('is_service_sale'):
        return parsed
    item_name = txn.get('item')
    qty = float(txn.get('qty') or 0)
    if bad_item_name(item_name):
        return parsed
    item, score = find_best_stock_item(db, item_name)
    if item and 0.88 <= score < 0.995:
        parsed['clarification_needed'] = (
            f'Similar stock item already exists: "{item["name"]}". Please select the existing item or write a clearly different new item name.'
            if english else
            f'Stock mein similar item already hai: "{item["name"]}". Existing item select karein ya naya item clearly different naam se likhein.'
        )
        parsed['clarification_type'] = 'item_name'
        parsed['understood'] = True
        parsed['transaction'] = txn
        return parsed
    if not item or score < 0.88:
        suggestions = stock_item_suggestions(db)
        hint = (', '.join(suggestions) if suggestions else ('No stock items available' if english else 'Stock mein koi item available nahi'))
        parsed['clarification_needed'] = (
            f'Stock item "{item_name}" was not found. Please write the exact stock item name. Available: {hint}'
            if english else
            f'Stock item "{item_name}" nahi mila. Exact stock item name likhein. Available: {hint}'
        )
        parsed['clarification_type'] = 'item_name'
        parsed['understood'] = True
        return parsed
    available = float(item['qty_on_hand'] or 0)
    txn['item'] = item['name']
    if qty > 0 and available < qty:
        parsed['clarification_needed'] = (
            f'Stock insufficient for {item["name"]}. Available {available:g}, required {qty:g}. Purchase/opening stock first.'
            if english else
            f'{item["name"]} ka stock kam hai. Available {available:g}, required {qty:g}. Pehle purchase/opening stock add karein.'
        )
        parsed['clarification_type'] = 'stock_shortage'
        parsed['understood'] = True
    parsed['transaction'] = txn
    return parsed

def add_purchase_stock_clarification_if_needed(db, parsed, english=True):
    if (parsed or {}).get('clarification_needed'):
        return parsed
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') != 'purchase':
        return parsed
    item_name = txn.get('item')
    if bad_item_name(item_name):
        return parsed
    item, score = find_best_stock_item(db, item_name)
    if item and 0.88 <= score < 0.995:
        parsed['clarification_needed'] = (
            f'Similar stock item already exists: "{item["name"]}". If this is the same item, write exact name "{item["name"]}". If it is a new model/item, write "new item {item_name}".'
            if english else
            f'Stock mein similar item already hai: "{item["name"]}". Agar yehi item hai to exact name "{item["name"]}" likhein. Agar naya model/item hai to "new item {item_name}" likhein.'
        )
        parsed['clarification_type'] = 'item_name'
        parsed['understood'] = True
    elif item and score >= 0.995:
        txn['item'] = item['name']
        parsed['transaction'] = txn
    return parsed

def upsert_stock_item(db, item_name, unit='units', rate=0, sale_rate=0, force_new=False):
    existing = find_item_by_name(db, item_name)
    if existing and not force_new:
        if unit and unit != existing['unit']:
            db.execute("UPDATE items SET unit=? WHERE id=?", (unit, existing['id']))
        if float(rate or 0) > 0 and float(existing['purchase_rate'] or 0) <= 0:
            db.execute("UPDATE items SET purchase_rate=? WHERE id=?", (rate, existing['id']))
        if float(sale_rate or 0) > 0:
            db.execute("UPDATE items SET sale_rate=? WHERE id=?", (sale_rate, existing['id']))
        return db.execute("SELECT * FROM items WHERE id=?", (existing['id'],)).fetchone()
    fuzzy, score = find_best_stock_item(db, item_name)
    if fuzzy and score >= 0.995 and not force_new:
        if unit and unit != fuzzy['unit']:
            db.execute("UPDATE items SET unit=? WHERE id=?", (unit, fuzzy['id']))
        if float(rate or 0) > 0 and float(fuzzy['purchase_rate'] or 0) <= 0:
            db.execute("UPDATE items SET purchase_rate=? WHERE id=?", (rate, fuzzy['id']))
        if float(sale_rate or 0) > 0:
            db.execute("UPDATE items SET sale_rate=? WHERE id=?", (sale_rate, fuzzy['id']))
        return db.execute("SELECT * FROM items WHERE id=?", (fuzzy['id'],)).fetchone()
    clean_name = str(item_name).strip()
    if force_new and existing:
        base = clean_name
        n = 2
        while db.execute("SELECT id FROM items WHERE lower(name)=lower(?)", (clean_name,)).fetchone():
            clean_name = f"{base} ({n})"
            n += 1
    db.execute("INSERT INTO items(name,unit,purchase_rate,sale_rate,qty_on_hand) VALUES(?,?,?,?,0)",
        (clean_name, unit or 'units', float(rate or 0), float(sale_rate or 0)))
    return find_item_by_name(db, clean_name)

def merge_duplicate_stock_items(db):
    groups = {}
    for row in db.execute("SELECT * FROM items WHERE is_service=0 ORDER BY id").fetchall():
        groups.setdefault(str(row['name'] or '').strip().lower(), []).append(row)
    for rows in groups.values():
        master = rows[0]
        rates = [float(r['purchase_rate'] or 0) for r in rows if float(r['purchase_rate'] or 0) > 0]
        rate = rates[0] if rates else 0
        if len(rows) > 1:
            for r in rows[1:]:
                db.execute("UPDATE stock_movements SET item_id=?, item_name=? WHERE item_id=?",
                    (master['id'], master['name'], r['id']))
                db.execute("DELETE FROM items WHERE id=?", (r['id'],))
        moves = db.execute("""
            SELECT sm.movement_type,sm.qty,sm.rate
            FROM stock_movements sm
            JOIN journal_entries je ON je.id=sm.entry_id
            WHERE sm.item_id=? AND je.status='posted'
            ORDER BY sm.id
        """, (master['id'],)).fetchall()
        total_qty = float(master['qty_on_hand'] or 0)
        if moves:
            total_qty = sum((1 if m['movement_type']=='in' else -1)*float(m['qty'] or 0) for m in moves)
            in_rates = [float(m['rate'] or 0) for m in moves if m['movement_type']=='in' and float(m['rate'] or 0)>0]
            if in_rates:
                rate = in_rates[-1]
        db.execute("UPDATE items SET qty_on_hand=?, purchase_rate=? WHERE id=?",
            (total_qty, rate, master['id']))

def recalc_inventory_costs(db, respect_lock=True):
    """Rebuild weighted-average inventory costs and account balances.

    Entries dated inside a closed (locked) period are never rewritten, so a
    month that has been closed keeps the numbers it was closed with.
    """
    lock = locked_until(db) if respect_lock else ''
    sale_costs = {}
    for item in db.execute("SELECT id FROM items WHERE is_service=0 ORDER BY id").fetchall():
        qty = 0.0
        value = 0.0
        moves = db.execute("""
            SELECT sm.*, je.entry_type, je.date AS entry_date
            FROM stock_movements sm
            JOIN journal_entries je ON je.id=sm.entry_id
            WHERE sm.item_id=? AND je.status='posted'
            ORDER BY sm.date,sm.id
        """, (item['id'],)).fetchall()
        for m in moves:
            mqty = float(m['qty'] or 0)
            rate = float(m['rate'] or 0)
            frozen = bool(lock) and str(m['entry_date'] or '') <= lock
            if m['movement_type'] == 'in':
                qty += mqty
                value += mqty * rate
            else:
                avg = value / qty if qty > 0 else rate
                if frozen:
                    # Keep the cost this closed-period entry was posted with.
                    avg = rate or avg
                cost = round(mqty * avg, 2)
                if not frozen:
                    db.execute("UPDATE stock_movements SET rate=? WHERE id=?", (avg, m['id']))
                    if m['entry_type'] == 'sale':
                        sale_costs[m['entry_id']] = sale_costs.get(m['entry_id'], 0) + cost
                qty -= mqty
                value -= cost
                if qty <= 0:
                    qty = max(qty, 0.0)
                    value = 0.0
                elif value < 0:
                    value = 0.0
        avg_rate = value / qty if qty > 0 else 0
        db.execute("UPDATE items SET qty_on_hand=?, purchase_rate=? WHERE id=?", (round(qty,4), round(avg_rate,4), item['id']))
    cogs_id = get_or_create_account(db,'Purchase / COGS','Expense')
    stock_id = get_or_create_account(db,'Stock / Inventory','Asset')
    for entry_id, cost in sale_costs.items():
        cogs_lines = db.execute("SELECT id FROM journal_lines WHERE entry_id=? AND account_name='Purchase / COGS' AND debit>0 ORDER BY id", (entry_id,)).fetchall()
        stock_lines = db.execute("SELECT id FROM journal_lines WHERE entry_id=? AND account_name='Stock / Inventory' AND credit>0 ORDER BY id", (entry_id,)).fetchall()
        party_row = db.execute("SELECT party_name FROM journal_lines WHERE entry_id=? AND party_name!='' LIMIT 1", (entry_id,)).fetchone()
        party = party_row['party_name'] if party_row else ''
        if cogs_lines:
            db.execute("UPDATE journal_lines SET debit=?, credit=0 WHERE id=?", (round(cost,2), cogs_lines[0]['id']))
            for extra in cogs_lines[1:]:
                db.execute("DELETE FROM journal_lines WHERE id=?", (extra['id'],))
        else:
            db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)", (entry_id,cogs_id,'Purchase / COGS',round(cost,2),0,party))
        if stock_lines:
            db.execute("UPDATE journal_lines SET debit=0, credit=? WHERE id=?", (round(cost,2), stock_lines[0]['id']))
            for extra in stock_lines[1:]:
                db.execute("DELETE FROM journal_lines WHERE id=?", (extra['id'],))
        else:
            db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)", (entry_id,stock_id,'Stock / Inventory',0,round(cost,2),party))
    db.execute("UPDATE accounts SET balance=0")
    db.execute("""
        UPDATE accounts SET balance=COALESCE((
            SELECT SUM(jl.debit-jl.credit)
            FROM journal_lines jl
            JOIN journal_entries je ON je.id=jl.entry_id
            WHERE jl.account_id=accounts.id AND je.status='posted'
        ),0)
    """)

def current_stock_book_value(db):
    return float(db.execute("SELECT COALESCE(SUM(qty_on_hand*purchase_rate),0) FROM items WHERE is_service=0").fetchone()[0])

def stock_gl_balance(db):
    row = db.execute("SELECT balance FROM accounts WHERE name='Stock / Inventory'").fetchone()
    return float(row['balance']) if row else 0.0

def reconcile_stock_gl(db):
    marker = 'Stock Valuation Reconciliation'
    db.execute("UPDATE journal_entries SET status='void' WHERE entry_type='adjustment' AND description=? AND status='posted'", (marker,))
    recalc_inventory_costs(db)
    stock_value = round(current_stock_book_value(db), 2)
    gl_value = round(stock_gl_balance(db), 2)
    diff = round(stock_value - gl_value, 2)
    if abs(diff) < 0.01:
        return {'adjusted': False, 'difference': 0, 'entry_id': None}
    today = datetime.date.today().isoformat()
    stock_id = get_or_create_account(db, 'Stock / Inventory', 'Asset')
    adj_id = get_or_create_account(db, 'Stock Valuation Adjustment', 'Equity')
    eid = db.execute(
        "INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no,original_text) VALUES(?,?,?,?,?,?)",
        (today, marker, 'adjustment', abs(diff), next_voucher_no(db, 'adjustment', today), json.dumps({'stock_value': stock_value, 'stock_gl_before': gl_value, 'difference': diff}))
    ).lastrowid
    if diff > 0:
        lines = [
            (eid, stock_id, 'Stock / Inventory', diff, 0, ''),
            (eid, adj_id, 'Stock Valuation Adjustment', 0, diff, ''),
        ]
    else:
        amt = abs(diff)
        lines = [
            (eid, adj_id, 'Stock Valuation Adjustment', amt, 0, ''),
            (eid, stock_id, 'Stock / Inventory', 0, amt, ''),
        ]
    db.executemany("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)", lines)
    recalc_inventory_costs(db)
    return {'adjusted': True, 'difference': diff, 'entry_id': eid}

def merge_duplicate_bank_accounts(db):
    rows = db.execute("""
        SELECT *
        FROM accounts
        WHERE type='Asset' AND name <> 'Cash in Hand'
          AND (cash_bank=1 OR name LIKE 'Bank -%' OR lower(name) LIKE '%bank%' OR lower(name) LIKE '%hbl%' OR lower(name) LIKE '%mcb%' OR lower(name) LIKE '%ubl%')
        ORDER BY id
    """).fetchall()
    groups = {}
    for row in rows:
        key = bank_match_key(row['name'])
        if key:
            groups.setdefault(key, []).append(row)
    for group in groups.values():
        if len(group) <= 1:
            continue
        preferred = preferred_bank_display_name(group[0]['name'])
        master = next((r for r in group if r['name'] == preferred), None) or group[0]
        for row in group:
            if row['id'] == master['id']:
                continue
            db.execute("UPDATE journal_lines SET account_id=?, account_name=? WHERE account_id=?",
                (master['id'], master['name'], row['id']))
            db.execute("UPDATE journal_lines SET account_name=? WHERE account_name=?",
                (master['name'], row['name']))
            db.execute("DELETE FROM accounts WHERE id=?", (row['id'],))
        db.execute("UPDATE accounts SET cash_bank=1 WHERE id=?", (master['id'],))

def recalc_party_balances(db):
    db.execute("UPDATE parties SET balance=0")
    parties = db.execute("SELECT id,name,type FROM parties").fetchall()
    for p in parties:
        ledger_account = f"{p['name']} Ledger"
        row = db.execute("""
            SELECT COALESCE(SUM(jl.debit),0) debit, COALESCE(SUM(jl.credit),0) credit
            FROM journal_lines jl
            JOIN journal_entries je ON je.id=jl.entry_id
            WHERE je.status='posted' AND jl.account_name=?
        """, (ledger_account,)).fetchone()
        net = float(row['debit'] or 0) - float(row['credit'] or 0)
        if p['type'] == 'vendor':
            balance = -net
        else:
            balance = net
        db.execute("UPDATE parties SET balance=? WHERE id=?", (round(balance,2), p['id']))

SYSTEM_PROMPT = """You are an expert accounting AI for Datanura AI Accounting Software.
Understand Urdu, Roman Urdu, English.
Return ONLY valid JSON — no markdown, no explanation.

Format:
{"intent":"purchase|sale|payment|receipt|salary|expense|asset|transfer|unknown","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"English desc","type":"purchase|sale|payment|receipt|salary|expense|asset|transfer","party":"name or null","party_type":"vendor|customer|employee|null","item":"first item or null","items":[{"item":"item name","qty":1,"unit":"pcs","rate":0,"total":0}],"qty":null,"unit":null,"rate":null,"total":0,"via":"cash|bank-hbl|bank-mcb|bank-ubl|bank-js|credit|transfer","bank_name":"Bank - HBL|Bank - MCB|Bank - UBL|Bank - JS|null","journal_lines":[{"account":"Name","debit":0,"credit":0}]}}

RULES (CRITICAL - NEVER BREAK):
1. total = qty * rate EXACTLY (NEVER double)
2. SUM(debit) MUST equal SUM(credit) — ALWAYS
3. EXACTLY one debit line, one credit line per entry
4. Purchase credit: Dr "Purchase / COGS", Cr "PartyName Ledger"
5. Purchase cash: Dr "Purchase / COGS", Cr "Cash in Hand"
6. Purchase HBL: Dr "Purchase / COGS", Cr "Bank - HBL"
7. Sale credit: Dr "CustomerName Ledger", Cr "Sales Revenue" — CUSTOMER IS ALWAYS DEBIT
8. Sale cash: Dr "Cash in Hand", Cr "Sales Revenue"
9. Payment HBL: Dr "PartyName Ledger", Cr "Bank - HBL"
10. Payment cash: Dr "PartyName Ledger", Cr "Cash in Hand"
11. Receipt cash: Dr "Cash in Hand", Cr "CustomerName Ledger"
12. Receipt bank: Dr "Bank - HBL/MCB/Meezan/JS", Cr "CustomerName Ledger"
13. Salary: Dr "Salaries Expense", Cr "Cash in Hand" (NO EOBI, party_type=employee)
14. Expense: Dr specific expense account, Cr "Cash in Hand" or bank
15. SALE = customer OWES US = customer DEBIT. NEVER credit the customer in a sale.
16. Product/item name must be the real stock item only. Remove party names and Roman Urdu grammar words like k/ka/ke/ki/kia.
17. Bank names can appear before or after the word bank. "Bank of Punjab" means Bank of Punjab, never "Bank - OF Punjab".
18. If product name is unclear, return clarification_needed instead of inventing item "Item".
19. Bank/cash transfers are NOT payments or receipts. Example "bank se cash nikalwaya", "cash bank mein jama", "HBL se Meezan transfer" = type "transfer". Debit destination account, credit source account. No party ledger.
20. For purchase/sale with multiple products from/to the same party, fill transaction.items with every product line and set total to the sum of all item totals. Keep transaction.item/qty/rate as the first item for compatibility.

EXAMPLES:
"Product 10pcs kharida Supplier se 1000 rate" -> {"intent":"purchase","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Purchase Product 10pcs from Supplier @1000/pc","type":"purchase","party":"Supplier","party_type":"vendor","item":"Product","qty":10,"unit":"pcs","rate":1000,"total":10000,"via":"credit","bank_name":null,"journal_lines":[{"account":"Purchase / COGS","debit":10000,"credit":0},{"account":"Supplier Ledger","debit":0,"credit":10000}]}}
"Supplier ko 100000 payment HBL se" -> {"intent":"payment","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Payment to Supplier Rs.100000 via HBL","type":"payment","party":"Supplier","party_type":"vendor","item":null,"qty":null,"unit":null,"rate":null,"total":100000,"via":"bank-hbl","bank_name":"Bank - HBL","journal_lines":[{"account":"Supplier Ledger","debit":100000,"credit":0},{"account":"Bank - HBL","debit":0,"credit":100000}]}}
"Customer se 5000 cash mila" -> {"intent":"receipt","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Cash receipt from Customer Rs.5000","type":"receipt","party":"Customer","party_type":"customer","item":null,"qty":null,"unit":null,"rate":null,"total":5000,"via":"cash","bank_name":null,"journal_lines":[{"account":"Cash in Hand","debit":5000,"credit":0},{"account":"Customer Ledger","debit":0,"credit":5000}]}}
"Employee salary 2000 di" -> {"intent":"salary","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Salary paid to Employee Rs.2000","type":"salary","party":"Employee","party_type":"employee","item":null,"qty":null,"unit":null,"rate":null,"total":2000,"via":"cash","bank_name":null,"journal_lines":[{"account":"Salaries Expense","debit":2000,"credit":0},{"account":"Cash in Hand","debit":0,"credit":2000}]}}
"5 chairs kharidi Office Furniture se 5000 rate HBL bank se" -> {"intent":"purchase","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Purchase 5 Chairs from Office Furniture @Rs.5000/pc via HBL Bank","type":"purchase","party":"Office Furniture","party_type":"vendor","item":"Chair","qty":5,"unit":"pcs","rate":5000,"total":25000,"via":"bank-hbl","bank_name":"Bank - HBL","journal_lines":[{"account":"Purchase / COGS","debit":25000,"credit":0},{"account":"Bank - HBL","debit":0,"credit":25000}]}}
"25kg item kharida Supplier se 100 rate cash se" -> {"intent":"purchase","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Purchase Item 25kg from Supplier @Rs.100/kg Cash","type":"purchase","party":"Supplier","party_type":"vendor","item":"Item","qty":25,"unit":"kg","rate":100,"total":2500,"via":"cash","bank_name":null,"journal_lines":[{"account":"Purchase / COGS","debit":2500,"credit":0},{"account":"Cash in Hand","debit":0,"credit":2500}]}}
"3 pcs item cash pe becha 150 rate" -> {"intent":"sale","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Cash Sale Item 3pcs @Rs.150/pc Walk-in Customer","type":"sale","party":null,"party_type":null,"item":"Item","qty":3,"unit":"pcs","rate":150,"total":450,"via":"cash","bank_name":null,"journal_lines":[{"account":"Cash in Hand","debit":450,"credit":0},{"account":"Sales Revenue","debit":0,"credit":450}]}}
"City Store se 4500 meezan bank mein mila" -> {"intent":"receipt","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Receipt from City Store Rs.4500 via Meezan Bank","type":"receipt","party":"City Store","party_type":"customer","item":null,"qty":null,"unit":null,"rate":null,"total":4500,"via":"bank-meezan","bank_name":"Bank - Meezan","journal_lines":[{"account":"Bank - Meezan","debit":4500,"credit":0},{"account":"City Store Ledger","debit":0,"credit":4500}]}}
"5 Product Customer ko sale kia @ 6000 each" -> {"intent":"sale","understood":true,"missing_fields":[],"clarification_needed":null,"transaction":{"description":"Sale 5 Product to Customer @Rs.6000/pc","type":"sale","party":"Customer","party_type":"customer","item":"Product","qty":5,"unit":"pcs","rate":6000,"total":30000,"via":"credit","bank_name":null,"journal_lines":[{"account":"Customer Ledger","debit":30000,"credit":0},{"account":"Sales Revenue","debit":0,"credit":30000}]}}
Return ONLY JSON."""

# Model ids are overridable so a provider deprecation does not need a code change.
AI_MODEL_IDS = {
    'gemini':   os.environ.get('DATANURA_GEMINI_MODEL',   'gemini-1.5-flash'),
    'claude':   os.environ.get('DATANURA_CLAUDE_MODEL',   'claude-sonnet-5'),
    'deepseek': os.environ.get('DATANURA_DEEPSEEK_MODEL', 'deepseek-chat'),
    'gpt4':     os.environ.get('DATANURA_OPENAI_MODEL',   'gpt-4o'),
    'mistral':  os.environ.get('DATANURA_MISTRAL_MODEL',  'mistral-small-latest'),
    'grok':     os.environ.get('DATANURA_GROK_MODEL',     'grok-beta'),
}

def call_ai(msg, model, api_key, ctx=''):
    full = (f"Previous: {ctx}\n\n" if ctx else '') + msg
    if model in ('gemini','gemini-flash'):
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{AI_MODEL_IDS['gemini']}:generateContent?key={api_key}"
        payload = {"contents":[{"parts":[{"text":SYSTEM_PROMPT+"\n\nUser: "+full}]}],"generationConfig":{"temperature":0.1,"maxOutputTokens":1500}}
        headers = {"Content-Type":"application/json"}
    elif model == 'claude':
        url = "https://api.anthropic.com/v1/messages"
        payload = {"model":AI_MODEL_IDS['claude'],"max_tokens":1500,"system":SYSTEM_PROMPT,"messages":[{"role":"user","content":full}]}
        headers = {"Content-Type":"application/json","x-api-key":api_key,"anthropic-version":"2023-06-01"}
    elif model == 'deepseek':
        url = "https://api.deepseek.com/v1/chat/completions"
        payload = {"model":AI_MODEL_IDS['deepseek'],"messages":[{"role":"system","content":SYSTEM_PROMPT},{"role":"user","content":full}],"temperature":0.1,"max_tokens":1500}
        headers = {"Content-Type":"application/json","Authorization":f"Bearer {api_key}"}
    elif model == 'gpt4':
        url = "https://api.openai.com/v1/chat/completions"
        payload = {"model":AI_MODEL_IDS['gpt4'],"messages":[{"role":"system","content":SYSTEM_PROMPT},{"role":"user","content":full}],"temperature":0.1,"max_tokens":1500}
        headers = {"Content-Type":"application/json","Authorization":f"Bearer {api_key}"}
    elif model == 'mistral':
        url = "https://api.mistral.ai/v1/chat/completions"
        payload = {"model":AI_MODEL_IDS['mistral'],"messages":[{"role":"system","content":SYSTEM_PROMPT},{"role":"user","content":full}],"temperature":0.1,"max_tokens":1500}
        headers = {"Content-Type":"application/json","Authorization":f"Bearer {api_key}"}
    elif model == 'grok':
        url = "https://api.x.ai/v1/chat/completions"
        payload = {"model":AI_MODEL_IDS['grok'],"messages":[{"role":"system","content":SYSTEM_PROMPT},{"role":"user","content":full}],"temperature":0.1,"max_tokens":1500}
        headers = {"Content-Type":"application/json","Authorization":f"Bearer {api_key}"}
    else:
        return None, "Unknown model"
    try:
        req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method='POST')
        with urllib.request.urlopen(req, timeout=30) as r:
            result = json.loads(r.read().decode())
        if model in ('gemini','gemini-flash'): text = result['candidates'][0]['content']['parts'][0]['text']
        elif model == 'claude': text = result['content'][0]['text']
        else: text = result['choices'][0]['message']['content']
        return text, None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode()[:300]}"
    except Exception as e:
        return None, str(e)

def detect_bank(text, bank_names=None):
    t = text.lower()
    alias_name = explicit_bank_from_text(text, bank_names)
    if alias_name:
        return 'bank-custom', resolve_bank_name_from_list(alias_name, bank_names)
    for name in sorted(bank_names or [], key=lambda n: len(str(n)), reverse=True):
        key = bank_match_key(name)
        text_key = bank_match_key(t)
        if key and (key in text_key or all(part in text_key.split() for part in key.split())):
            return 'bank-custom', name
    banks = [('hbl','Bank - HBL'),('mcb','Bank - MCB'),('ubl','Bank - UBL'),('meezan','Bank - Meezan'),('js','Bank - JS')]
    for key, name in banks:
        if key in t:
            return f'bank-{key}', name
    if any(k in t for k in ['cash','naqad']):
        return 'cash', None
    return 'credit', None

def cleaned_bank_words(raw, before_bank=False):
    stop = {
        'the','of','ma','mein','me','se','ko','to','from','receive','received','payment',
        'paid','mila','ki','mili','di','dia','diya','diye','kia','kiya','cash','lac',
        'lakh','amount','rs','rupees'
    }
    words = [w for w in str(raw or '').split() if w not in stop]
    if before_bank:
        words = words[-3:]
    else:
        words = words[:3]
    return words

def bank_display_from_words(words, suffix_bank=False):
    if not words:
        return None
    name = ' '.join(w.upper() if len(w) <= 3 else w.capitalize() for w in words)
    return f'{name} Bank' if suffix_bank else f'Bank - {name}'

def explicit_bank_from_text(text, bank_names=None):
    t = re.sub(r'[^a-z0-9 ]+', ' ', str(text or '').lower())
    t = re.sub(r'\s+', ' ', t).strip()
    neg_split = re.split(r'\b(?:nai|nahi|nahin|not)\b', t)
    search_texts = [neg_split[-1].strip(), t] if len(neg_split) > 1 else [t]
    aliases = [
        ('mcb islamic bank', 'Bank - MCB Islamic'),
        ('mcb islamic', 'Bank - MCB Islamic'),
        ('bank al habib', 'Bank AL Habib'),
        ('bank alhabib', 'Bank AL Habib'),
        ('al habib', 'Bank AL Habib'),
        ('alhabib', 'Bank AL Habib'),
        ('habib bank limited', 'Bank - HBL'),
        ('habib bank', 'Bank - HBL'),
        ('habib metro', 'Habib Metro Bank'),
        ('habib metropolitan', 'Habib Metro Bank'),
        ('hmb', 'Habib Metro Bank'),
        ('alfalah', 'Bank Alfalah'),
        ('faysal', 'Faysal Bank'),
        ('askari', 'Askari Bank'),
        ('allied', 'Allied Bank'),
        ('standard chartered', 'Standard Chartered Bank'),
        ('scb', 'Standard Chartered Bank'),
        ('bank islami', 'BankIslami'),
        ('bankislami', 'BankIslami'),
        ('dubai islamic', 'Dubai Islamic Bank'),
        ('soneri', 'Soneri Bank'),
        ('bank of punjab', 'Bank of Punjab'),
        ('the bank of punjab', 'Bank of Punjab'),
        ('bop', 'Bank of Punjab'),
        ('punjab bank', 'Bank of Punjab'),
        ('nbp', 'National Bank of Pakistan'),
        ('national bank', 'National Bank of Pakistan'),
        ('meezan', 'Bank - Meezan'),
        ('mcb', 'Bank - MCB'),
        ('ubl', 'Bank - UBL'),
        ('js', 'Bank - JS'),
        ('hbl', 'Bank - HBL'),
    ]
    for text_to_search in search_texts:
        for key, name in aliases:
            if re.search(rf'\b{re.escape(key)}\b', text_to_search):
                return resolve_bank_name_from_list(name, bank_names)
    for text_to_search in search_texts:
        for name in sorted(bank_names or [], key=lambda n: len(str(n)), reverse=True):
            key = bank_match_key(name)
            text_key = bank_match_key(text_to_search)
            if key and all(part in text_key.split() for part in key.split()):
                return name
    for text_to_search in search_texts:
        m = re.search(r'\b([a-z][a-z ]{1,30})\s+bank\b', text_to_search)
        if m:
            words = cleaned_bank_words(m.group(1), before_bank=True)
            if words:
                return bank_display_from_words(words, suffix_bank=True)
    m_after = re.search(r'\bbank\s+([a-z][a-z ]{1,30}?)(?:\s+(?:ma|mein|me|se|ko|to|from|receive|received|payment|paid|mila|di|dia|kia|kiya)\b|$)', search_texts[0])
    if m_after:
        raw = m_after.group(1)
        first = raw.split()[0] if raw.split() else ''
        if first in {'ma','mein','me','se','ko','to','from'}:
            return None
        words = cleaned_bank_words(raw)
        if words:
            return bank_display_from_words(words)
    return None

def force_transaction_bank_from_text(parsed, text, bank_names=None):
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') not in ('receipt','payment','purchase','sale','expense','salary','asset','transfer'):
        return parsed
    if txn.get('type') == 'transfer':
        source, dest = infer_transfer_accounts(text, bank_names)
        total = float(txn.get('total') or extract_amount(text) or 0)
        if source and dest and total > 0:
            txn['description'] = f'Transfer from {source} to {dest} Rs.{total:,.0f}'
            txn['party'] = None
            txn['party_type'] = None
            txn['via'] = 'transfer'
            txn['bank_name'] = source if source != 'Cash in Hand' else dest
            txn['journal_lines'] = [
                {'account': dest, 'debit': total, 'credit': 0},
                {'account': source, 'debit': 0, 'credit': total}
            ]
            parsed['transaction'] = txn
        return parsed
    bank_name = explicit_bank_from_text(text, bank_names)
    if not bank_name:
        return parsed
    bank_name = resolve_bank_name_from_list(bank_name, bank_names)
    if 'cash' in str(txn.get('via') or '').lower():
        return parsed
    total = float(txn.get('total') or 0)
    party = (txn.get('party') or '').strip()
    txn['bank_name'] = bank_name
    txn['via'] = 'bank-custom'
    typ = txn.get('type')
    if typ == 'receipt':
        txn['journal_lines'] = [{'account':bank_name,'debit':total,'credit':0},{'account':(party + ' Ledger') if party else 'Walk-in Customer Ledger','debit':0,'credit':total}]
    elif typ == 'payment':
        txn['journal_lines'] = [{'account':(party + ' Ledger') if party else 'Accounts Payable','debit':total,'credit':0},{'account':bank_name,'debit':0,'credit':total}]
    elif typ == 'sale':
        txn['journal_lines'] = [{'account':bank_name,'debit':total,'credit':0},{'account':'Sales Revenue','debit':0,'credit':total}]
    elif typ == 'purchase':
        txn['journal_lines'] = [{'account':'Stock / Inventory' if txn.get('item') and txn.get('qty') else 'Purchase / COGS','debit':total,'credit':0},{'account':bank_name,'debit':0,'credit':total}]
    elif typ == 'salary':
        txn['journal_lines'] = [{'account':'Salaries Expense','debit':total,'credit':0},{'account':bank_name,'debit':0,'credit':total}]
    elif typ in ('expense','asset'):
        debit_acc = 'Fixed Assets' if typ == 'asset' else next((l.get('account') for l in txn.get('journal_lines',[]) if float(l.get('debit',0) or 0)>0), 'Miscellaneous Expense')
        txn['journal_lines'] = [{'account':debit_acc,'debit':total,'credit':0},{'account':bank_name,'debit':0,'credit':total}]
    parsed['transaction'] = txn
    return parsed

def like_escape(value):
    """Escape LIKE wildcards so a search for '100%' does not match everything."""
    return str(value or '').replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

def parse_num(value):
    if value is None:
        return 0.0
    try:
        return float(str(value).replace(',', '').strip())
    except (TypeError, ValueError):
        return 0.0

def money_value(number, unit=''):
    num = parse_num(number)
    unit = str(unit or '').lower()
    if unit in ('lac','lakh','lacs','lakhs'):
        return num * 100000
    if unit in ('k','thousand','hazaar','hazar'):
        return num * 1000
    return num

def extract_amount(text):
    t = str(text or '').lower()
    money_matches = list(re.finditer(r'(\d[\d,]*(?:\.\d+)?)\s*(lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar)?\b', t))
    if not money_matches:
        return 0
    return money_value(money_matches[-1].group(1), money_matches[-1].group(2))

def normalize_words(text):
    t = str(text or '').lower()
    t = re.sub(r'(\d)\s*(lac|lakh|lacs|lakhs|kg|kgs|ltr|liter|litre|pcs|pc|piece|pieces)\b', r'\1 \2', t)
    t = re.sub(r'[^a-z0-9@.\s-]+', ' ', t)
    return re.sub(r'\s+', ' ', t).strip()

def title_name(value, default='Party'):
    value = re.sub(r'[@]', ' ', str(value or ''))
    value = re.sub(r'\s+', ' ', value).strip(' -')
    return value.title() if value else default

def clean_employee_name(value):
    value = normalize_words(value)
    value = re.sub(r'\b(salary|tankhwa|tankha|pay|paid|payment|di|dia|diya|de|dea|ki|ka|ko|cash|bank|se|rs|rupees|rupay|hazar|hazaar|lac|lakh|thousand|amount)\b', ' ', value, flags=re.I)
    value = re.sub(r'\b\d[\d,]*(?:\.\d+)?\b', ' ', value)
    value = re.sub(r'\s+', ' ', value).strip()
    return title_name(value, 'Employee')

def extract_salary_employee_name(text):
    nt = normalize_words(text)
    patterns = [
        r'^\s*(.+?)\s+(?:ko|ki|ke)\s+(?:salary|tankhwa|tankha)\b',
        r'^\s*(.+?)\s+(?:salary|tankhwa|tankha)\s+(?:pay|paid|di|dia|diya|de|dea)\b',
        r'\b(?:salary|tankhwa|tankha)\s+(?:to|ko)?\s*(.+?)(?:\s+(?:ko|ki|ke|di|dia|diya|de|dea|paid|pay|cash|bank)|$)',
    ]
    for pat in patterns:
        m = re.search(pat, nt, flags=re.I)
        if m:
            name = clean_employee_name(m.group(1))
            if name and name != 'Employee':
                return name
    return clean_employee_name(nt)

def infer_qty_rate_total(text):
    t = normalize_words(text)
    unit_words = r'(?:pcs?|pieces?|units?|kg|kgs|ltr|liters?|litres?|dozen)'
    qty = None
    unit = 'units'
    rate = None

    m = re.search(rf'\b(\d[\d,]*(?:\.\d+)?)\s*({unit_words})\b', t)
    if m:
        qty = parse_num(m.group(1))
        unit = m.group(2)
    else:
        m = re.search(r'\b(\d[\d,]*(?:\.\d+)?)\s+[a-z]', t)
        if m and not re.search(r'\b(?:rs|rupees?|rate|@|amount|total)\s*' + re.escape(m.group(1)), t):
            qty = parse_num(m.group(1))

    rate_patterns = [
        r'@\s*(\d[\d,]*(?:\.\d+)?)(?:\s*(lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar))?(?:\s*(?:each|per|rate|pc|pcs|unit|kg|ltr))?',
        r'\b(?:rate|per|each)\s*(?:rs\s*)?(\d[\d,]*(?:\.\d+)?)(?:\s*(lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar))?\b',
        r'\b(\d[\d,]*(?:\.\d+)?)(?:\s*(lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar))?\s*(?:rate|each|per)\b',
    ]
    for pat in rate_patterns:
        m = re.search(pat, t)
        if m:
            rate = money_value(m.group(1), m.group(2) if len(m.groups()) > 1 else '')
            break

    if qty and rate:
        return qty, unit, rate, qty * rate
    return qty, unit, rate, extract_amount(text)

def clean_item_text(text):
    s = normalize_words(text)
    s = re.sub(r'\b\d[\d,]*(?:\.\d+)?\s*(?:lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar|kg|kgs|ltr|liter|litre|pcs|pc|piece|pieces)?\b', ' ', s)
    s = re.sub(r'@', ' ', s)
    s = re.sub(r'\b(kharida|khareeda|kharidi|khareedi|purchase|purchased|sale|sold|becha|bechi|k|ka|ke|ki|kay|kia|kiya|kya|se|from|ko|to|bank|payment|cash|rate|each|per|par|at|rs|rs\.|rupees|meezan|hbl|mcb|ubl|js|credit|pe|pay|receive|received|mila|di|dia|with|tax|gst|sales)\b', ' ', s, flags=re.I)
    s = re.sub(r'\s+', ' ', s).strip(' -')
    return s.title() if s else 'Item'

def remove_party_from_item_text(text, party):
    s = normalize_words(text)
    p = normalize_words(party)
    if not s or not p or p == 'party':
        return s
    s = re.sub(rf'\b{re.escape(p)}\b', ' ', s, flags=re.I)
    for word in p.split():
        if word not in {'trader','store','customer','enterprises','enterprise','company','shop','mart','supplier'}:
            s = re.sub(rf'\b{re.escape(word)}\b', ' ', s, flags=re.I)
    s = re.sub(r'\s+', ' ', s).strip()
    return s

def bad_item_name(item):
    n = normalize_words(item)
    if not n:
        return True
    if n in {'item','stock','product','goods','maal','inventory'}:
        return True
    words = n.split()
    if len(words) == 1 and len(words[0]) <= 1:
        return True
    if words[-1] in {'k','ka','ke','ki','kay'}:
        return True
    return False

def clean_item_from_trade_text(text, txn_type, party=None):
    s = normalize_words(text)
    if txn_type == 'purchase':
        if re.search(r'\b(?:se|from)\b', s):
            before, after = re.split(r'\b(?:se|from)\b', s, 1)
            if re.search(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before):
                if re.match(r'\s*(?:purchase|purchased|kharida|khareeda|kharidi|khareedi)\b', before):
                    parts = re.split(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before, 1)
                    s = parts[1] if len(parts) > 1 else before
                else:
                    s = re.split(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before, 1)[0]
            else:
                s = after
        s = re.split(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', s, 1)[0]
    elif txn_type == 'sale':
        if re.search(r'\b(?:ko|to)\b', s):
            before_party, after_party = re.split(r'\b(?:ko|to)\b', s, 1)
            after_item = re.split(r'\b(?:sale|sold|becha|bechi)\b', after_party, 1)[0].strip()
            if re.search(r'\b(?:sale|sold|becha|bechi)\b', before_party):
                parts = re.split(r'\b(?:sale|sold|becha|bechi)\b', before_party, 1)
                s = parts[1] if len(parts) > 1 else before_party
            else:
                s = after_item if after_item else remove_party_from_item_text(before_party, party)
        else:
            before_party = re.split(r'\b(?:sale|sold|becha|bechi)\b', s, 1)[0]
            s = remove_party_from_item_text(before_party, party)
    s = re.split(r'\b(?:from|se|to|ko|cash|bank|hbl|mcb|ubl|meezan|js)\b', s, 1)[0]
    return clean_item_text(s)

def fallback_party(text, txn_type):
    s = normalize_words(text)
    s = re.sub(r'\b\d[\d,]*(?:\.\d+)?\s*(?:lac|lakh|lacs|lakhs|k|thousand|hazaar|hazar)?\b', ' ', s)
    s_for_party = re.sub(r'\b[a-z][a-z ]{0,30}\s+bank\s+(?:ma|mein|me|se|ko|to|from)\b', ' ', s, flags=re.I)
    s_for_party = re.sub(r'\bbank\s+(?:ma|mein|me|se|ko|to|from)\b', ' ', s_for_party, flags=re.I)
    s_for_party = re.sub(r'\bbank\s+[a-z][a-z ]{0,20}?\b(?=\s+(?:ma|mein|me|se|ko|to|from)\b|$)', ' ', s_for_party, flags=re.I)
    s_for_party = re.sub(r'\s+', ' ', s_for_party).strip()
    if txn_type == 'payment':
        m = re.search(r'(.+?)\s+(?:ko|to)\b', s_for_party, flags=re.I)
    elif txn_type == 'receipt':
        m = re.search(r'\b(?:payment\s+)?(?:receive(?:d)?|mila|milay|mili|ai|aai|aayi|aya|aaya)\s+(?:ki\s+)?(.+?)\s+(?:se|from)\b', s_for_party, flags=re.I)
        if not m:
            m = re.search(r'(.+?)\s+(?:se|from)\b', s_for_party, flags=re.I)
    elif txn_type == 'purchase':
        m_before = re.search(r'\b(.+?)\s+(?:se|from)\b', s, flags=re.I)
        if m_before:
            before = m_before.group(1)
            after = re.split(r'\b(?:se|from)\b', s, 1, flags=re.I)[1]
            if re.search(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before, flags=re.I):
                if re.match(r'\s*(?:purchase|purchased|kharida|khareeda|kharidi|khareedi)\b', before, flags=re.I):
                    party = re.split(r'\b(?:cash|bank|credit|udhar|par|pe|@|rate|each|per|rs|rupees)\b', after, 1, flags=re.I)[0]
                else:
                    parts = re.split(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before, 1, flags=re.I)
                    party = parts[1] if len(parts) > 1 else after
            else:
                parts = re.split(r'\b(?:kharida|khareeda|kharidi|khareedi|purchase|purchased)\b', before, flags=re.I)
                party = parts[-1] if len(parts) > 1 else before
            m = None
        else:
            m = re.search(r'\b(?:from|se)\s+(.+?)(?:\s+(?:cash|bank|credit|udhar|par|pe)|$)', s, flags=re.I)
    elif txn_type == 'sale':
        m_start = re.search(r'^\s*(.+?)\s+(?:ko|to)\b', s_for_party, flags=re.I)
        if m_start:
            party = m_start.group(1)
            m = None
        else:
            m_direct = re.search(r'\b(?:to|ko)\s+(.+?)(?:\s+(?:cash|bank|credit|udhar|par|pe|rate|each|per|rs|rupees|with|tax|gst)|$)', s_for_party, flags=re.I)
            if m_direct:
                party = m_direct.group(1)
                m = None
            else:
                m_before = re.search(r'\b(.+?)\s+(?:ko|to)\b', s_for_party, flags=re.I)
                if m_before:
                    before = m_before.group(1)
                    parts = re.split(r'\b(?:sale|sold|becha|bechi)\b', before, flags=re.I)
                    party = parts[-1] if len(parts) > 1 and parts[-1].strip() else before
                    m = None
                else:
                    m = re.search(r'\b(?:to|ko)\s+(.+?)(?:\s+(?:cash|bank|credit|udhar|par|pe)|$)', s_for_party, flags=re.I)
    else:
        m = None
    if 'party' not in locals():
        party = m.group(1) if m else ''
    party = re.sub(r'\b(payment|receipt|purchase|purchased|kharida|khareeda|kharidi|khareedi|sale|sold|becha|bechi|cash|bank|hbl|mcb|ubl|meezan|js|mila|k|ka|ke|ki|kay|kia|kiya|kya|di|dia|diya|diye|paid|received|receive|rs|rupees|alfalah|faysal|askari|standard|chartered|allied|bank)\b', ' ', party, flags=re.I)
    return title_name(party)

def parser_confidence(parsed):
    txn = (parsed or {}).get('transaction') or {}
    typ = txn.get('type')
    total = float(txn.get('total') or 0)
    if not typ or total <= 0:
        return False
    if typ == 'transfer':
        lines = txn.get('journal_lines') or []
        return len(lines) >= 2 and bool(lines[0].get('account')) and bool(lines[1].get('account'))
    if typ in ('purchase','sale'):
        return (bool(txn.get('item')) and not bad_item_name(txn.get('item'))
                and float(txn.get('qty') or 0) > 0 and float(txn.get('rate') or 0) > 0)
    if typ in ('payment','receipt'):
        return bool(txn.get('party')) and txn.get('party') != 'Party'
    if typ in ('salary','expense'):
        return True
    return False

def account_from_transfer_segment(segment, bank_names=None):
    s = normalize_words(segment)
    if re.search(r'\bcash(?:\s+in\s+hand)?\b|\bnaqad\b', s):
        return 'Cash in Hand'
    bank = explicit_bank_from_text(s, bank_names)
    return bank if bank else None

def infer_transfer_accounts(text, bank_names=None):
    s = normalize_words(text)
    if not re.search(r'\b(cash|bank|hbl|mcb|ubl|meezan|js|alfalah|faysal|askari|allied|habib|punjab|bop|nbp)\b', s):
        return None, None

    transfer_words = (
        r'transfer|bank\s+transfer|cash\s+nikal|cash\s+withdraw|withdraw|withdrawal|'
        r'nikalwaya|nikalwa|nikala|nikali|jama|deposit'
    )
    if not re.search(rf'\b(?:{transfer_words})\b', s):
        return None, None

    source = None
    dest = None

    if re.search(r'\b(cash\s+nikal|withdraw|withdrawal|nikalwaya|nikalwa|nikala|nikali)\b', s):
        before_se = re.split(r'\bse\b', s, 1)[0] if re.search(r'\bse\b', s) else s
        source = account_from_transfer_segment(before_se, bank_names) or explicit_bank_from_text(s, bank_names)
        if re.search(r'\bcash(?:\s+in\s+hand)?\b|\bnaqad\b', s):
            dest = 'Cash in Hand'

    if re.search(r'\b(jama|deposit)\b', s) and re.search(r'\bcash(?:\s+in\s+hand)?\b|\bnaqad\b', s):
        cash_pos = min([p for p in [s.find('cash'), s.find('naqad')] if p >= 0] or [10**9])
        bank_match = explicit_bank_from_text(s, bank_names)
        bank_pos = 10**9
        for word in ['bank','hbl','mcb','ubl','meezan','js','alfalah','faysal','askari','allied','habib','punjab','bop','nbp']:
            p = s.find(word)
            if p >= 0:
                bank_pos = min(bank_pos, p)
        if bank_match:
            if cash_pos < bank_pos:
                source, dest = 'Cash in Hand', bank_match
            elif not source:
                source, dest = bank_match, 'Cash in Hand'

    if re.search(r'\btransfer\b', s) and re.search(r'\bse\b', s):
        left, right = re.split(r'\bse\b', s, 1)
        source = account_from_transfer_segment(left, bank_names) or source
        dest = account_from_transfer_segment(right, bank_names) or dest

    if source == dest:
        return None, None
    return source, dest

def needs_bank_name_clarification(parsed, source_text=''):
    txn = (parsed or {}).get('transaction') or {}
    text = normalize_words(source_text)
    if 'bank' not in text:
        return False
    if txn.get('bank_name') or 'cash' in str(txn.get('via') or '').lower():
        return False
    return txn.get('type') in ('payment','receipt','purchase','sale','expense','salary','asset')

def add_item_name_clarification_if_needed(parsed, english=True):
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') in ('purchase','sale') and bad_item_name(txn.get('item')):
        parsed['clarification_needed'] = (
            'Product name is unclear. Please rewrite with exact item name, quantity, rate, and party.'
            if english else
            'Product ka naam clear nahi hai. Exact item name, quantity, rate aur party ke sath dobara likhein.'
        )
        parsed['clarification_type'] = 'item_name'
        parsed['understood'] = True
    return parsed

def fallback_parse_transaction(msg, bank_names=None):
    t = msg.lower()
    via, bank_name = detect_bank(msg, bank_names)
    paid_account = bank_name or ('Cash in Hand' if via == 'cash' else None)
    transfer_source, transfer_dest = infer_transfer_accounts(msg, bank_names)
    if transfer_source and transfer_dest:
        total = extract_amount(msg)
        if total <= 0:
            return None
        txn = {
            'description': f'Transfer from {transfer_source} to {transfer_dest} Rs.{total:,.0f}',
            'type': 'transfer',
            'party': None,
            'party_type': None,
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': 'transfer',
            'bank_name': transfer_source if transfer_source != 'Cash in Hand' else transfer_dest,
            'journal_lines': [
                {'account': transfer_dest, 'debit': total, 'credit': 0},
                {'account': transfer_source, 'debit': 0, 'credit': total}
            ]
        }
        return {'intent':'transfer','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['salary','tankhwa','tankha']):
        total = extract_amount(msg)
        if total <= 0:
            return None
        party = extract_salary_employee_name(msg)
        credit_acc = paid_account or 'Cash in Hand'
        txn = {
            'description': f'Salary paid to {party} Rs.{total:,.0f}',
            'type': 'salary',
            'party': party,
            'party_type': 'employee',
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':'Salaries Expense','debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'salary','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['expense','kharcha','rent','utility','bill','bijli','gas']):
        total = extract_amount(msg)
        if total <= 0:
            return None
        credit_acc = paid_account or 'Cash in Hand'
        if 'rent' in t:
            debit_acc = 'Rent Expense'
        elif any(k in t for k in ['utility','bill','electric','bijli','gas']):
            debit_acc = 'Utility Expense'
        elif any(k in t for k in ['transport','freight','delivery']):
            debit_acc = 'Transport Expense'
        else:
            debit_acc = 'Miscellaneous Expense'
        txn = {
            'description': f'{debit_acc} Rs.{total:,.0f}',
            'type': 'expense',
            'party': None,
            'party_type': None,
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':debit_acc,'debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'expense','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}
    receipt_signal = (
        any(k in t for k in ['receipt','received','receive','mila','milay','mili','se aya','se aaya'])
        or re.search(r'\bpayment\s+(?:ai|aai|aayi|ayi|aya|aaya|receive(?:d)?)\b', t)
        or re.search(r'\b(?:ai|aai|aayi|ayi|aya|aaya)\b.*\b(?:se|from)\b', t)
    )
    payment_signal = (
        any(k in t for k in ['payment','paid','ko diya','ko dia','ko deya','ko diye','ko pay'])
        or re.search(r'\bko\b.*\b(?:di|dia|diya|diye|paid|payment|pay)\b', t)
    )

    if receipt_signal:
        total = extract_amount(msg)
        if total <= 0:
            return None
        party = fallback_party(msg, 'receipt')
        debit_acc = paid_account or 'Cash in Hand'
        txn = {
            'description': f'Receipt from {party} Rs.{total:,.0f}',
            'type': 'receipt',
            'party': party,
            'party_type': 'customer',
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':debit_acc,'debit':total,'credit':0},
                {'account': f'{party} Ledger','debit':0,'credit':total}
            ]
        }
        return {'intent':'receipt','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if payment_signal:
        total = extract_amount(msg)
        if total <= 0:
            return None
        party = fallback_party(msg, 'payment')
        credit_acc = paid_account or 'Cash in Hand'
        txn = {
            'description': f'Payment to {party} Rs.{total:,.0f}',
            'type': 'payment',
            'party': party,
            'party_type': 'vendor',
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account': f'{party} Ledger','debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'payment','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    service_signal = any(k in t for k in ['service','consulting','consultancy','design','development','repair','maintenance','installation','support','subscription','fees','fee','charges'])
    if service_signal and re.search(r'\b(ko|to|client|customer)\b', t):
        total = extract_amount(msg)
        if total <= 0:
            return None
        party = fallback_party(msg, 'sale') if re.search(r'\b(ko|to)\b', t) else None
        service_name = clean_item_text(re.split(r'\b(?:ko|to)\b', normalize_words(msg), 1)[0]) or 'Service'
        debit_acc = paid_account or (f'{party} Ledger' if party and party != 'Party' else 'Cash in Hand')
        txn = {
            'description': f'Service Sale {service_name} Rs.{total:,.0f}',
            'type': 'sale',
            'party': party if party and party != 'Party' else None,
            'party_type': 'customer' if party and party != 'Party' else None,
            'service_name': service_name,
            'service_qty': None,
            'service_rate': None,
            'is_service_sale': True,
            'item': None,
            'items': [],
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':debit_acc,'debit':total,'credit':0},
                {'account':'Sales Revenue','debit':0,'credit':total}
            ]
        }
        return {'intent':'sale','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['purchase','kharida','khareeda','kharidi','khareedi']):
        qty, unit, rate, total = infer_qty_rate_total(msg)
        if total <= 0:
            return None
        party = fallback_party(msg, 'purchase') if re.search(r'\b(se|from)\b', t) else None
        item = clean_item_from_trade_text(msg, 'purchase', party)
        credit_acc = paid_account or 'Accounts Payable'
        if party and party != 'Party' and not paid_account:
            credit_acc = f'{party} Ledger'
        txn = {
            'description': f'Purchase {item} {qty:g} {unit} @Rs.{rate:,.0f}' if qty and rate else f'Purchase {item} Rs.{total:,.0f}',
            'type': 'purchase',
            'party': party if party != 'Party' else None,
            'party_type': 'vendor' if party and party != 'Party' else None,
            'item': item,
            'qty': qty or 1,
            'unit': unit,
            'rate': rate or total,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':'Purchase / COGS','debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'purchase','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['sale','becha','sold']):
        qty, unit, rate, total = infer_qty_rate_total(msg)
        if total <= 0:
            return None
        party = fallback_party(msg, 'sale') if re.search(r'\b(ko|to)\b', t) else None
        item = clean_item_from_trade_text(msg, 'sale', party)
        debit_acc = paid_account or (f'{party} Ledger' if party and party != 'Party' else 'Cash in Hand')
        txn = {
            'description': f'Sale {item} {qty:g} {unit} @Rs.{rate:,.0f}' if qty and rate else f'Sale {item} Rs.{total:,.0f}',
            'type': 'sale',
            'party': party if party and party != 'Party' else None,
            'party_type': 'customer' if party and party != 'Party' else None,
            'item': item,
            'qty': qty or 1,
            'unit': unit,
            'rate': rate or total,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':debit_acc,'debit':total,'credit':0},
                {'account':'Sales Revenue','debit':0,'credit':total}
            ]
        }
        return {'intent':'sale','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['salary','tankhwa','tankha']):
        total = extract_amount(msg)
        if total <= 0:
            return None
        party = extract_salary_employee_name(msg)
        credit_acc = paid_account or 'Cash in Hand'
        txn = {
            'description': f'Salary paid to {party} Rs.{total:,.0f}',
            'type': 'salary',
            'party': party,
            'party_type': 'employee',
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':'Salaries Expense','debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'salary','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}

    if any(k in t for k in ['expense','kharcha','rent','utility']):
        total = extract_amount(msg)
        if total <= 0:
            return None
        credit_acc = paid_account or 'Cash in Hand'
        if 'rent' in t:
            debit_acc = 'Rent Expense'
        elif any(k in t for k in ['utility','bill','electric','bijli','gas']):
            debit_acc = 'Utility Expense'
        elif any(k in t for k in ['transport','freight','delivery']):
            debit_acc = 'Transport Expense'
        else:
            debit_acc = 'Miscellaneous Expense'
        txn = {
            'description': f'Expense Rs.{total:,.0f}',
            'type': 'expense',
            'party': None,
            'party_type': None,
            'item': None,
            'qty': None,
            'unit': None,
            'rate': None,
            'total': total,
            'via': via,
            'bank_name': bank_name,
            'journal_lines': [
                {'account':debit_acc,'debit':total,'credit':0},
                {'account':credit_acc,'debit':0,'credit':total}
            ]
        }
        return {'intent':'expense','understood':True,'missing_fields':[],'clarification_needed':None,'transaction':txn}
    return None

def needs_item_classification(parsed, source_text=''):
    txn = (parsed or {}).get('transaction') or {}
    if txn.get('type') != 'purchase' or not txn.get('item'):
        return False
    item = str(txn.get('item') or '').lower()
    full_text = f"{source_text} {json.dumps(parsed, ensure_ascii=False)}".lower()
    office_words = ['office', 'chair', 'table', 'furniture', 'computer', 'laptop', 'printer', 'vehicle', 'van', 'ac', 'air conditioner']
    resale_words = ['resale', 'sale ke liye', 'stock', 'inventory', 'maal', 'trader', 'supplier']
    own_use_words = ['office ke liye', 'office use', 'apne liye', 'khud ke liye', 'business use', 'fixed asset', 'asset']
    has_qty_rate = float(txn.get('qty') or 0) > 1 and float(txn.get('rate') or 0) > 0
    has_resale_signal = any(w in full_text for w in resale_words)
    has_own_use_signal = any(w in full_text for w in own_use_words)
    if not any(w in item for w in office_words):
        return False
    if has_own_use_signal:
        return True
    if has_resale_signal or has_qty_rate:
        return False
    return True

@app.route('/')
def index(): return send_from_directory('../frontend','index.html')

@app.route('/api/company', methods=['GET','POST'])
def company():
    db = get_db()
    if request.method == 'POST':
        d  = request.json
        ex = db.execute("SELECT id,api_key FROM company LIMIT 1").fetchone()
        # An empty api_key in the payload means "leave it as it is", so that the
        # masked value the UI receives can never blank out a saved key.
        new_key = (d.get('api_key') or '').strip()
        if ex:
            api_key = new_key or (ex['api_key'] or '')
            db.execute("UPDATE company SET name=?,ntn=?,business_types=?,ai_model=?,api_key=?,language=?,allow_negative_cash=?,default_tax_rate=?,fiscal_year_start=? WHERE id=?",
                (d['name'],d.get('ntn',''),json.dumps(d.get('business_types',[])),
                 d.get('ai_model','gemini'),api_key,d.get('language','en'),
                 1 if d.get('allow_negative_cash') else 0,float(d.get('default_tax_rate') or 0),d.get('fiscal_year_start','01-01'),ex['id']))
        else:
            db.execute("INSERT INTO company(name,ntn,business_types,ai_model,api_key,language,allow_negative_cash,default_tax_rate,fiscal_year_start) VALUES(?,?,?,?,?,?,?,?,?)",
                (d['name'],d.get('ntn',''),json.dumps(d.get('business_types',[])),
                 d.get('ai_model','gemini'),new_key,d.get('language','en'),
                 1 if d.get('allow_negative_cash') else 0,float(d.get('default_tax_rate') or 0),d.get('fiscal_year_start','01-01')))
        db.commit(); db.close(); return jsonify({'ok':True})
    row = db.execute("SELECT * FROM company LIMIT 1").fetchone()
    if row:
        r = dict(row); r['business_types'] = json.loads(r.get('business_types','[]'))
        # Never hand the stored AI key back to the browser; the server uses it directly.
        stored_key = (r.get('api_key') or '').strip()
        r['api_key'] = ''
        r['api_key_set'] = bool(stored_key)
        db.close(); return jsonify(r)
    db.close(); return jsonify(None)

def auth_user_payload(tenant_id, username, role, user_id=None):
    tenant_id = safe_tenant_id(tenant_id)
    username = (username or '').strip().lower()
    role = (role or '').strip().lower()
    return {
        'id': user_id or 0,
        'username': username,
        'email': username,
        'role': role,
        'active': 1,
        'tenant_id': tenant_id,
        'company_id': tenant_id,
        'token': create_session(tenant_id, username, role),
    }

MIN_PASSWORD_LEN = 8

def password_policy_error(password):
    if len(str(password or '')) < MIN_PASSWORD_LEN:
        return f'Password kam az kam {MIN_PASSWORD_LEN} characters ka hona chahiye.'
    return None

# Simple in-process throttle so password guessing is not free.
_LOGIN_ATTEMPTS = {}
LOGIN_MAX_ATTEMPTS = int(os.environ.get('DATANURA_LOGIN_MAX_ATTEMPTS', '10'))
LOGIN_WINDOW_SECONDS = int(os.environ.get('DATANURA_LOGIN_WINDOW_SECONDS', '300'))

def login_throttled(key):
    now = datetime.datetime.now().timestamp()
    hits = [t for t in _LOGIN_ATTEMPTS.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
    _LOGIN_ATTEMPTS[key] = hits
    return len(hits) >= LOGIN_MAX_ATTEMPTS

def record_login_failure(key):
    now = datetime.datetime.now().timestamp()
    _LOGIN_ATTEMPTS.setdefault(key, []).append(now)
    if len(_LOGIN_ATTEMPTS) > 5000:
        _LOGIN_ATTEMPTS.clear()

def clear_login_failures(key):
    _LOGIN_ATTEMPTS.pop(key, None)

@app.route('/api/auth/signup', methods=['POST'])
def auth_signup():
    d = request.json or {}
    company_name = (d.get('name') or d.get('company_name') or '').strip()
    username = (d.get('username') or d.get('email') or '').strip().lower()
    password = d.get('password') or ''
    if not company_name or not username or not password:
        return jsonify({'error':'Company name, email/username aur password zaroori hain'}),400
    policy_error = password_policy_error(password)
    if policy_error:
        return jsonify({'error':policy_error}),400
    base = safe_tenant_id(username.split('@')[0] or company_name)
    digest = hashlib.sha1(f'{username}:{company_name}'.encode()).hexdigest()[:10]
    tenant_id = safe_tenant_id(f'{base}-{digest}')
    tenant_path = tenant_db_path(tenant_id)
    init_db(tenant_path, backup=False)

    auth_db = get_auth_db()
    try:
        auth_db.execute("INSERT INTO tenants(id,company_name,email) VALUES(?,?,?)",
                        (tenant_id, company_name, username))
        auth_db.execute("INSERT INTO tenant_users(tenant_id,username,password_hash,role) VALUES(?,?,?,?)",
                        (tenant_id, username, hash_password(password), 'admin'))
        auth_db.commit()
    except sqlite3.IntegrityError:
        auth_db.rollback()
        auth_db.close()
        return jsonify({'error':'Is email/username se account pehle se mojood hai'}),400
    auth_db.close()

    db = open_db(tenant_path)
    try:
        db.execute("DELETE FROM users WHERE username=?", (username,))
        db.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",
                   (username, hash_password(password), 'admin'))
        ex = db.execute("SELECT id FROM company LIMIT 1").fetchone()
        payload = (company_name, d.get('ntn',''), json.dumps(d.get('business_types',[])),
                   d.get('ai_model','mistral'), d.get('api_key',''), d.get('language','en'),
                   1 if d.get('allow_negative_cash') else 0, float(d.get('default_tax_rate') or 0),
                   d.get('fiscal_year_start','01-01'))
        if ex:
            db.execute("UPDATE company SET name=?,ntn=?,business_types=?,ai_model=?,api_key=?,language=?,allow_negative_cash=?,default_tax_rate=?,fiscal_year_start=? WHERE id=?",
                       payload + (ex['id'],))
        else:
            db.execute("INSERT INTO company(name,ntn,business_types,ai_model,api_key,language,allow_negative_cash,default_tax_rate,fiscal_year_start) VALUES(?,?,?,?,?,?,?,?,?)",
                       payload)
        db.commit()
    finally:
        db.close()
    return jsonify({'ok':True,'tenant_id':tenant_id,'user':auth_user_payload(tenant_id, username, 'admin')})

@app.route('/api/auth/login',methods=['POST'])
def auth_login():
    d=request.json or {}
    username=(d.get('username') or d.get('email') or '').strip().lower()
    password=d.get('password') or ''
    throttle_key=f"{request.remote_addr or '-'}|{username}"
    if login_throttled(throttle_key):
        return jsonify({'error':'Bohat zyada ghalat attempts. Thori der baad dobara koshish karein.'}),429

    auth_db = get_auth_db()
    try:
        candidates = auth_db.execute(
            "SELECT id,tenant_id,username,password_hash,role,active FROM tenant_users WHERE username=?",
            (username,)
        ).fetchall()
        row = next((r for r in candidates if verify_password(password, r['password_hash'])), None)
        if row and password_needs_upgrade(row['password_hash']):
            auth_db.execute("UPDATE tenant_users SET password_hash=? WHERE id=?", (hash_password(password), row['id']))
            auth_db.commit()
    finally:
        auth_db.close()
    if row:
        if not row['active']:
            record_login_failure(throttle_key)
            return jsonify({'error':'User disabled hai'}),401
        clear_login_failures(throttle_key)
        return jsonify({'ok':True,'user':auth_user_payload(row['tenant_id'], row['username'], row['role'], row['id'])})

    # Single-company / local install: users live in the company database itself.
    db=get_db()
    try:
        local=db.execute("SELECT id,username,password_hash,role,active FROM users WHERE username=?", (username,)).fetchone()
        if not local or not verify_password(password, local['password_hash']) or not local['active']:
            record_login_failure(throttle_key)
            return jsonify({'error':'Username ya password ghalat hai'}),401
        if password_needs_upgrade(local['password_hash']):
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (hash_password(password), local['id']))
            db.commit()
        weak = username in SEEDED_DEFAULTS and verify_password(SEEDED_DEFAULTS[username], local['password_hash'])
    finally:
        db.close()
    clear_login_failures(throttle_key)
    payload = auth_user_payload('', local['username'], local['role'], local['id'])
    payload['must_change_password'] = bool(weak)
    return jsonify({'ok':True,'user':payload,'must_change_password':bool(weak)})

@app.route('/api/auth/logout',methods=['POST'])
def auth_logout():
    destroy_session((request.headers.get('X-Auth-Token') or '').strip())
    return jsonify({'ok':True})

@app.route('/api/auth/change-password',methods=['POST'])
def auth_change_password():
    ctx=auth_context()
    d=request.json or {}
    current=d.get('current_password') or ''
    new=d.get('new_password') or ''
    err=password_policy_error(new)
    if err:
        return jsonify({'error':err}),400
    username=(ctx['username'] or '').strip().lower()
    tenant_id=ctx['tenant_id']

    db=get_db()
    try:
        row=db.execute("SELECT id,password_hash FROM users WHERE lower(username)=?", (username,)).fetchone()
        if row and not verify_password(current, row['password_hash']):
            return jsonify({'error':'Purana password ghalat hai'}),400
        new_hash=hash_password(new)
        if row:
            db.execute("UPDATE users SET password_hash=? WHERE id=?", (new_hash, row['id']))
            db.commit()
    finally:
        db.close()

    if tenant_id:
        auth_db=get_auth_db()
        try:
            trow=auth_db.execute("SELECT id,password_hash FROM tenant_users WHERE tenant_id=? AND username=?",
                                 (tenant_id, username)).fetchone()
            if trow:
                if not verify_password(current, trow['password_hash']):
                    return jsonify({'error':'Purana password ghalat hai'}),400
                auth_db.execute("UPDATE tenant_users SET password_hash=? WHERE id=?", (new_hash, trow['id']))
            # Every other session for this user is invalidated on password change.
            auth_db.execute("DELETE FROM sessions WHERE tenant_id=? AND username=? AND token_hash<>?",
                            (tenant_id, username, token_digest((request.headers.get('X-Auth-Token') or '').strip())))
            auth_db.commit()
        finally:
            auth_db.close()
    return jsonify({'ok':True})

@app.route('/api/auth/users',methods=['GET','POST'])
def auth_users():
    db=get_db()
    if request.method=='POST':
        d=request.json or {}
        username=(d.get('username') or '').strip()
        password=d.get('password') or ''
        role=d.get('role') or 'viewer'
        if not username or not password or role not in ('admin','accountant','viewer'):
            db.close(); return jsonify({'error':'Username, password aur valid role zaroori hain'}),400
        policy_error=password_policy_error(password)
        if policy_error:
            db.close(); return jsonify({'error':policy_error}),400
        try:
            pw_hash=hash_password(password)
            db.execute("INSERT INTO users(username,password_hash,role) VALUES(?,?,?)",(username,pw_hash,role))
            db.commit()
            tenant_id = effective_tenant_id()
            if tenant_id:
                auth_db = get_auth_db()
                try:
                    # Scoped to this tenant only — never clobber the same username in another tenant.
                    existing = auth_db.execute(
                        "SELECT id FROM tenant_users WHERE tenant_id=? AND username=?",
                        (tenant_id, username.lower())).fetchone()
                    if existing:
                        auth_db.execute(
                            "UPDATE tenant_users SET password_hash=?,role=?,active=1 WHERE id=?",
                            (pw_hash, role, existing['id']))
                    else:
                        auth_db.execute(
                            "INSERT INTO tenant_users(tenant_id,username,password_hash,role,active) VALUES(?,?,?,?,1)",
                            (tenant_id, username.lower(), pw_hash, role))
                    auth_db.commit()
                finally:
                    auth_db.close()
            db.close(); return jsonify({'ok':True})
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    rows=db.execute("SELECT id,username,role,active,created_at FROM users ORDER BY username").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/auth/users/<int:user_id>',methods=['DELETE'])
def auth_user_delete(user_id):
    db=get_db()
    user=db.execute("SELECT id,username,role,active FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        db.close(); return jsonify({'error':'User nahi mila'}),404
    if user['role']=='admin' and user['active']:
        admins=db.execute("SELECT COUNT(*) FROM users WHERE role='admin' AND active=1").fetchone()[0]
        if admins <= 1:
            db.close(); return jsonify({'error':'Last active admin delete/disable nahi ho sakta'}),400
    db.execute("UPDATE users SET active=0 WHERE id=?", (user_id,))
    db.commit(); db.close()
    tenant_id = effective_tenant_id()
    auth_db = get_auth_db()
    try:
        if tenant_id:
            auth_db.execute("UPDATE tenant_users SET active=0 WHERE tenant_id=? AND username=?",
                            (tenant_id, user['username'].lower()))
        # A disabled user must lose their live sessions immediately.
        auth_db.execute("DELETE FROM sessions WHERE tenant_id=? AND username=?",
                        (tenant_id, user['username'].lower()))
        auth_db.commit()
    finally:
        auth_db.close()
    return jsonify({'ok':True})

@app.route('/api/ai/chat', methods=['POST'])
def ai_chat():
    d       = request.json
    msg     = d.get('message','').strip()
    model   = d.get('model','gemini')
    history = d.get('history',[])
    if not msg:    return jsonify({'error':'Empty message'}),400
    db_ctx = get_db()
    banks = bank_account_names(db_ctx)
    co = db_ctx.execute("SELECT language,business_types,api_key,ai_model FROM company LIMIT 1").fetchone()
    # Key precedence: explicit request key -> key saved by this company -> server env key.
    api_key = ((d.get('api_key','') or '').strip()
               or ((co['api_key'] or '').strip() if co else '')
               or server_api_key_for_model(model))
    lang = (co['language'] if co else 'en') or 'en'
    try:
        business_types = json.loads(co['business_types'] or '[]') if co else []
    except Exception:
        business_types = []
    is_services = 'services' in business_types and not any(t in business_types for t in ['trading','retail','restaurant','manufacturing'])
    db_ctx.close()
    english = str(lang).lower().startswith('en')
    bank_clarification = 'Which bank should be used? Write the bank name, for example HBL, Meezan, or Bank AL Habib.' if english else 'Kaunsa bank use karna hai? Bank ka naam likhein, jaise HBL, Meezan, Bank AL Habib.'
    item_clarification = 'Is this purchase for stock, office asset, or expense? Reply: "stock", "asset", or "expense".' if english else 'Yeh purchase stock ke liye hai ya office asset/expense? Reply karein: "stock", "asset", ya "expense".'

    parsed = fallback_parse_transaction(msg, banks)
    if parsed and parser_confidence(parsed):
        parsed = force_transaction_bank_from_text(parsed, msg, banks)
        parsed = normalize_service_sale(parsed, is_services)
        parsed['transaction'] = enforce_qty_rate_total(parsed.get('transaction') or {})
        parsed = add_item_name_clarification_if_needed(parsed, english)
        db = get_db()
        parsed['transaction'] = canonicalize_purchase_item(db, parsed.get('transaction') or {})
        parsed = add_purchase_stock_clarification_if_needed(db, parsed, english)
        parsed['transaction'] = canonicalize_sale_item(db, parsed.get('transaction') or {})
        parsed = add_sale_stock_clarification_if_needed(db, parsed, english)
        parsed = apply_tax_preview_if_requested(db, parsed, msg)
        db.close()
        if needs_bank_name_clarification(parsed, msg):
            parsed['clarification_needed'] = bank_clarification
            parsed['clarification_type'] = 'bank_name'
            parsed['understood'] = True
        parsed['local_parser_used'] = True
        parsed['ai_tokens_saved'] = True
        if needs_item_classification(parsed, msg):
            parsed['clarification_needed'] = item_clarification
            parsed['clarification_type'] = 'item_classification'
            parsed['understood'] = True
        db = get_db()
        cid = db.execute("INSERT INTO ai_conversations(user_message,ai_response,entry_data) VALUES(?,?,?)",
            (msg,'LOCAL_PARSER',json.dumps(parsed))).lastrowid
        prune_ai_conversations(db)
        db.commit(); db.close()
        parsed['conversation_id'] = cid
        return jsonify(parsed)

    if not api_key:
        return jsonify({'error':'API key missing — server par AI key set nahi hai. Simple entries local parser se ho sakti hain.'}),400
    ctx = ' | '.join(f"{h.get('user','')}=>{h.get('intent','')}" for h in history[-3:])
    if banks:
        ctx = (ctx + ' | ' if ctx else '') + 'Available bank accounts: ' + ', '.join(banks)
    text, err = call_ai(msg, model, api_key, ctx)
    if err:
        parsed = fallback_parse_transaction(msg, banks)
        text = json.dumps(parsed) if parsed else ''
        if not parsed:
            return jsonify({'error':f'AI Error: {err}'}),500
        parsed['fallback_used'] = True
        parsed['fallback_reason'] = err
    else:
        clean = text.strip()
        if '```' in clean:
            parts = clean.split('```')
            for p in parts:
                p2 = p.strip()
                if p2.startswith('json'): p2 = p2[4:].strip()
                try: json.loads(p2); clean = p2; break
                except: pass
        clean = clean.strip()
        try: parsed = json.loads(clean)
        except:
            m = re.search(r'\{.*\}', clean, re.DOTALL)
            if m:
                try: parsed = json.loads(m.group())
                except:
                    parsed = fallback_parse_transaction(msg, banks)
                    parsed = normalize_service_sale(parsed, is_services)
                    text = json.dumps(parsed) if parsed else text
                    if not parsed: return jsonify({'error':f'Parse error. Raw: {text[:200]}'}),500
                    parsed['fallback_used'] = True
                    parsed['fallback_reason'] = 'AI response parse nahi hua'
            else:
                parsed = fallback_parse_transaction(msg, banks)
                parsed = normalize_service_sale(parsed, is_services)
                text = json.dumps(parsed) if parsed else text
                if not parsed: return jsonify({'error':f'Parse error. Raw: {text[:200]}'}),500
                parsed['fallback_used'] = True
                parsed['fallback_reason'] = 'AI response parse nahi hua'
    parsed = force_transaction_bank_from_text(parsed, msg, banks)
    parsed = normalize_service_sale(parsed, is_services)
    parsed['transaction'] = enforce_qty_rate_total(parsed.get('transaction') or {})
    parsed = add_item_name_clarification_if_needed(parsed, english)
    db = get_db()
    parsed['transaction'] = canonicalize_purchase_item(db, parsed.get('transaction') or {})
    parsed = add_purchase_stock_clarification_if_needed(db, parsed, english)
    parsed['transaction'] = canonicalize_sale_item(db, parsed.get('transaction') or {})
    parsed = add_sale_stock_clarification_if_needed(db, parsed, english)
    parsed = apply_tax_preview_if_requested(db, parsed, msg)
    db.close()
    if needs_bank_name_clarification(parsed, msg):
        parsed['clarification_needed'] = bank_clarification
        parsed['clarification_type'] = 'bank_name'
        parsed['understood'] = True
    if needs_item_classification(parsed, msg):
        parsed['clarification_needed'] = item_clarification
        parsed['clarification_type'] = 'item_classification'
        parsed['understood'] = True
    db = get_db()
    cid = db.execute("INSERT INTO ai_conversations(user_message,ai_response,entry_data) VALUES(?,?,?)",
        (msg,text,json.dumps(parsed))).lastrowid
    prune_ai_conversations(db)
    db.commit(); db.close()
    parsed['conversation_id'] = cid
    return jsonify(parsed)

@app.route('/api/entries/post', methods=['POST'])
def post_entry():
    d    = request.json
    txn  = d.get('transaction',{})
    cid  = d.get('conversation_id')
    if not txn: return jsonify({'error':'No transaction'}),400
    db   = get_db()
    today = (txn.get('date') or d.get('entry_date') or datetime.date.today().isoformat())
    try:
        today = validate_posting_date(db, today)
        if cid:
            txn['_strict_party_review'] = True
        txn = normalise_transaction_bank_accounts(db, txn)
        txn = sync_transaction_items(txn)
        txn = enforce_qty_rate_total(txn)
        txn = canonicalize_purchase_item(db, txn)
        txn = canonicalize_sale_item(db, txn)
        if party_looks_like_selected_item(txn):
            old_party = txn.get('party')
            txn['party'] = None
            txn['party_type'] = None
            txn['journal_lines'] = [
                {**line, 'account': 'Cash in Hand' if line.get('account') == f'{old_party} Ledger' else line.get('account')}
                for line in (txn.get('journal_lines') or [])
            ]
        if txn.get('type') in ('purchase','sale') and transaction_stock_items(txn):
            txn['description'] = selected_item_description(txn)
        txn = apply_tax_to_transaction(db, txn)
        party_error = party_precheck(db, txn)
        if party_error:
            return jsonify({'error':party_error}),400
        lines    = normalise_entry_lines(txn)
        total_dr = round(sum(float(l.get('debit',0)) for l in lines),2)
        total_cr = round(sum(float(l.get('credit',0)) for l in lines),2)

        # ── SMART AUTO-FIX: Rebuild correct journal lines if AI gave wrong ones ──
        needs_fix = (not lines) or (abs(total_dr - total_cr) > 0.01) or (total_dr == 0 and total_cr > 0) or (total_dr > 0 and total_cr == 0)
        if needs_fix:
            txn_type_fix = txn.get('type','')
            total_amt    = float(txn.get('total', max(total_dr, total_cr)))
            party        = (txn.get('party') or '').strip()
            via          = txn.get('via','credit')
            bank_name    = txn.get('bank_name','')
            # Determine cash/bank account
            if bank_name:
                cr_bank = bank_name
            elif 'hbl' in str(via): cr_bank = 'Bank - HBL'
            elif 'mcb' in str(via): cr_bank = 'Bank - MCB'
            elif 'ubl' in str(via): cr_bank = 'Bank - UBL'
            elif 'meezan' in str(via): cr_bank = 'Bank - Meezan'
            elif 'js' in str(via): cr_bank = 'Bank - JS'
            elif 'cash' in str(via): cr_bank = 'Cash in Hand'
            else: cr_bank = None

            if txn_type_fix == 'purchase':
                cr = cr_bank or (party + ' Ledger' if party else 'Cash in Hand')
                purchase_dr = 'Stock / Inventory' if transaction_stock_items(txn) else 'Purchase / COGS'
                lines = [{'account':purchase_dr,'debit':total_amt,'credit':0},
                         {'account':cr,'debit':0,'credit':total_amt}]
            elif txn_type_fix == 'sale':
                # Customer ALWAYS debit in sale
                dr = (cr_bank if cr_bank and via != 'credit' else None) or (party + ' Ledger' if party else 'Cash in Hand')
                lines = [{'account':dr,'debit':total_amt,'credit':0},
                         {'account':'Sales Revenue','debit':0,'credit':total_amt}]
            elif txn_type_fix == 'payment':
                cr = cr_bank or 'Cash in Hand'
                dr = (party + ' Ledger') if party else 'Accounts Payable'
                lines = [{'account':dr,'debit':total_amt,'credit':0},
                         {'account':cr,'debit':0,'credit':total_amt}]
            elif txn_type_fix == 'receipt':
                dr = cr_bank or 'Cash in Hand'
                cr = (party + ' Ledger') if party else 'Accounts Receivable'
                lines = [{'account':dr,'debit':total_amt,'credit':0},
                         {'account':cr,'debit':0,'credit':total_amt}]
            elif txn_type_fix == 'salary':
                cr = cr_bank or 'Cash in Hand'
                lines = [{'account':'Salaries Expense','debit':total_amt,'credit':0},
                         {'account':cr,'debit':0,'credit':total_amt}]
            elif txn_type_fix == 'expense':
                cr = cr_bank or 'Cash in Hand'
                # Try to keep original expense account name
                orig_dr = next((l['account'] for l in lines if float(l.get('debit',0))>0), 'Miscellaneous Expense')
                lines = [{'account':orig_dr,'debit':total_amt,'credit':0},
                         {'account':cr,'debit':0,'credit':total_amt}]
            elif txn_type_fix == 'transfer':
                debit_acc = next((l.get('account') for l in lines if float(l.get('debit',0) or 0)>0), None)
                credit_acc = next((l.get('account') for l in lines if float(l.get('credit',0) or 0)>0), None)
                if not debit_acc or not credit_acc:
                    return jsonify({'error':'Transfer entry clear nahi — source aur destination account dobara likhein'}),400
                lines = [{'account':debit_acc,'debit':total_amt,'credit':0},
                         {'account':credit_acc,'debit':0,'credit':total_amt}]
            else:
                return jsonify({'error':'Journal balance nahi — Dobara try karein'}),400

            total_dr = round(sum(float(l.get('debit',0)) for l in lines),2)
            total_cr = round(sum(float(l.get('credit',0)) for l in lines),2)

        if not lines:
            return jsonify({'error':'Journal lines missing — entry post nahi hui'}),400
        if abs(total_dr - total_cr) > 0.01 or total_dr <= 0:
            return jsonify({'error':'Journal balance nahi — Dobara try karein'}),400

        stock_error = stock_precheck(db, txn)
        if stock_error:
            return jsonify({'error':stock_error}),400
        purchase_stock_error = purchase_stock_precheck(db, txn)
        if purchase_stock_error:
            return jsonify({'error':purchase_stock_error}),400
        if txn.get('type') in ('purchase','sale') and transaction_stock_items(txn):
            txn['description'] = selected_item_description(txn)

        # Balance check for outgoing bank/cash credits.
        txn_type_chk = txn.get('type','')
        if txn_type_chk in ('payment','expense','salary','purchase','asset','transfer'):
            for line in lines:
                if float(line.get('credit',0)) > 0:
                    acc_name = line['account']
                    acc_row = db.execute("SELECT balance,cash_bank FROM accounts WHERE name=?", (acc_name,)).fetchone()
                    is_cash_bank = (acc_row and int(acc_row['cash_bank'] or 0)) or acc_name == txn.get('bank_name') or name_suggests_cash_bank(acc_name)
                    if is_cash_bank:
                        cr_amt = float(line.get('credit',0))
                        available = float(acc_row['balance']) if acc_row else 0.0
                        if available < cr_amt:
                            # the enclosing finally: closes the connection
                            return jsonify({'error': f'Insufficient balance! {acc_name} available: ₨{available:,.0f}, required: ₨{cr_amt:,.0f}, shortfall: ₨{cr_amt-available:,.0f}'}), 400

        vno = next_voucher_no(db, txn.get('type',''), today)
        wht_meta = {
            'wht_certificate_no': (txn.get('wht_certificate_no') or d.get('wht_certificate_no') or '').strip(),
            'wht_cpr_no': (txn.get('wht_cpr_no') or d.get('wht_cpr_no') or '').strip(),
            'wht_payment_date': (txn.get('wht_payment_date') or d.get('wht_payment_date') or '').strip(),
            'wht_section': (txn.get('wht_section') or d.get('wht_section') or '').strip(),
            'wht_notes': (txn.get('wht_notes') or d.get('wht_notes') or '').strip(),
        }
        eid = db.execute("""
            INSERT INTO journal_entries(
                date,description,entry_type,total_amount,original_text,voucher_no,reference_no,tax_data,
                wht_certificate_no,wht_cpr_no,wht_payment_date,wht_section,wht_notes
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (
            today, txn.get('description',''), txn.get('type',''), txn.get('total',0),
            d.get('original_text',''), vno, d.get('reference_no',''), json.dumps(txn.get('tax_summary') or {}),
            wht_meta['wht_certificate_no'], wht_meta['wht_cpr_no'], wht_meta['wht_payment_date'],
            wht_meta['wht_section'], wht_meta['wht_notes']
        )).lastrowid
        if txn.get('tax_summary'):
            ensure_tax_identity(db, eid, 'invoice', today)

        party_name = txn.get('party','') or ''
        for line in lines:
            aname = line['account']
            aid   = get_or_create_account(db, aname, account_type_for_line(aname, txn))
            dr,cr = float(line.get('debit',0)), float(line.get('credit',0))
            db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
                (eid,aid,aname,dr,cr,party_name))
            db.execute("UPDATE accounts SET balance=balance+?-? WHERE id=?",(dr,cr,aid))

        txn_type = txn.get('type','')
        total    = float(txn.get('total',0))

        # Party — skip for salary (goes to employee, not vendor ledger)
        if party_name and party_name.lower() not in ('null','none','walk-in','walking') and txn_type not in ('salary',):
            ptype = txn.get('party_type','both') or 'both'
            if ptype in ('employee','null',None): ptype = 'both'
            db.execute("INSERT OR IGNORE INTO parties(name,type) VALUES(?,?)",(party_name,ptype))
            chg = party_balance_delta(txn_type,total,party_name,lines)
            db.execute("UPDATE parties SET balance=balance+? WHERE name=?",(chg,party_name))

        # Employee record for salary
        if txn_type == 'salary' and party_name:
            db.execute("INSERT OR IGNORE INTO employees(name) VALUES(?)",(party_name,))

        # Stock
        stock_items = transaction_stock_items(txn)
        for stock_row in stock_items:
            item_name = stock_row.get('item')
            qty  = float(stock_row.get('qty') or 0)
            rate = float(stock_row.get('rate') or 0)
            unit = stock_row.get('unit') or 'units'
            move = 'in' if txn_type=='purchase' else 'out'
            purchase_rate = tax_base_rate_for_item(txn, item_name, qty, rate) if move == 'in' and txn.get('tax_summary') else rate
            item = upsert_stock_item(db, item_name, unit, rate if move=='in' else 0, stock_row.get('sale_rate') if move=='in' else 0, bool(txn.get('force_new_item')))
            if move=='in':
                db.execute("UPDATE items SET qty_on_hand=qty_on_hand+?,purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?",
                    (qty,purchase_rate,purchase_rate,item['id']))
                move_rate = purchase_rate
            else:
                cur = db.execute("SELECT qty_on_hand,purchase_rate FROM items WHERE id=?",(item['id'],)).fetchone()
                if cur and float(cur['qty_on_hand']) < qty:
                    db.rollback()
                    return jsonify({'error':f'Stock insufficient! {item_name} available: {float(cur["qty_on_hand"])}, required: {qty}'}),400
                move_rate = float(cur['purchase_rate'] or rate or 0)
                db.execute("UPDATE items SET qty_on_hand=qty_on_hand-? WHERE id=?",(qty,item['id']))
                cogs_amount = round(qty * move_rate, 2)
                if cogs_amount > 0:
                    cogs_id = get_or_create_account(db,'Purchase / COGS','Expense')
                    stock_id = get_or_create_account(db,'Stock / Inventory','Asset')
                    db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
                        (eid,cogs_id,'Purchase / COGS',cogs_amount,0,party_name))
                    db.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(cogs_amount,cogs_id))
                    db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
                        (eid,stock_id,'Stock / Inventory',0,cogs_amount,party_name))
                    db.execute("UPDATE accounts SET balance=balance-? WHERE id=?",(cogs_amount,stock_id))
            it = db.execute("SELECT id,name FROM items WHERE id=?",(item['id'],)).fetchone()
            if it:
                db.execute("INSERT INTO stock_movements(item_id,item_name,movement_type,qty,rate,party_name,entry_id,date) VALUES(?,?,?,?,?,?,?,?)",
                    (it['id'],it['name'],move,qty,move_rate,party_name,eid,today))

        # Fixed asset
        if txn_type=='asset':
            cost = float(txn.get('total',0))
            db.execute("INSERT INTO fixed_assets(name,purchase_date,cost,book_value,entry_id) VALUES(?,?,?,?,?)",
                (txn.get('item') or 'Asset',today,cost,cost,eid))

        recalc_inventory_costs(db)
        recalc_party_balances(db)
        if cid: db.execute("UPDATE ai_conversations SET status='approved' WHERE id=?",(cid,))
        db.commit()
        return jsonify({'ok':True,'entry_id':eid})
    except ValueError as e:
        db.rollback(); return jsonify({'error':str(e)}),400
    except Exception as e:
        db.rollback(); return jsonify({'error':str(e)}),500
    finally:
        db.close()

@app.route('/api/dashboard')
def dashboard():
    db    = get_db()
    today = datetime.date.today().isoformat()
    mo    = datetime.date.today().replace(day=1).isoformat()
    def sc(sql,*a):
        r=db.execute(sql,a).fetchone(); return float(r[0]) if r and r[0] else 0.0

    t_sales  = sc("SELECT COALESCE(SUM(jl.credit-jl.debit),0) FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND jl.account_name='Sales Revenue' AND je.date=?",today)
    t_pur    = sc("SELECT COALESCE(SUM(sm.qty*sm.rate),0) FROM stock_movements sm JOIN journal_entries je ON sm.entry_id=je.id WHERE je.status='posted' AND sm.movement_type='in' AND je.entry_type='purchase' AND je.date=?",today)
    m_sales  = sc("SELECT COALESCE(SUM(jl.credit-jl.debit),0) FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND jl.account_name='Sales Revenue' AND je.date>=?",mo)
    cogs     = sc("SELECT COALESCE(SUM(jl.debit-jl.credit),0) FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id JOIN accounts a ON jl.account_id=a.id WHERE a.name='Purchase / COGS' AND je.status='posted' AND je.date>=?",mo)
    m_expense = sc("SELECT COALESCE(SUM(jl.debit-jl.credit),0) FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id JOIN accounts a ON jl.account_id=a.id WHERE je.status='posted' AND a.type='Expense' AND a.name NOT IN ('Purchase / COGS') AND je.date>=?",mo)
    gross_profit = m_sales - cogs
    net_profit = gross_profit - m_expense
    stk_val  = sc("SELECT COALESCE(SUM(qty_on_hand*purchase_rate),0) FROM items WHERE is_service=0")
    # parties.balance is stored credit-positive for vendors and debit-positive for
    # everyone else. A party must land in exactly one bucket, decided by the sign
    # of its own balance — counting 'both' parties in both buckets double counted
    # every single balance.
    recv     = sc("""SELECT COALESCE(SUM(CASE WHEN type='vendor' THEN -balance ELSE balance END),0)
                     FROM parties
                     WHERE (type='vendor' AND balance<0) OR (type<>'vendor' AND balance>0)""")
    payb     = sc("""SELECT COALESCE(SUM(CASE WHEN type='vendor' THEN balance ELSE -balance END),0)
                     FROM parties
                     WHERE (type='vendor' AND balance>0) OR (type<>'vendor' AND balance<0)""")

    banks = {r['name']:float(r['balance']) for r in bank_account_rows(db)}
    total_cash = sum(banks.values())
    recent = [dict(r) for r in db.execute("SELECT date,description,entry_type,total_amount FROM journal_entries WHERE status='posted' ORDER BY created_at DESC LIMIT 10").fetchall()]
    low_stk= [dict(r) for r in db.execute("SELECT name,qty_on_hand,unit FROM items WHERE qty_on_hand<=min_qty LIMIT 5").fetchall()]
    chart_days = [(datetime.date.today() - datetime.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    sales_by_day = {r['date']: float(r['amount'] or 0) for r in db.execute("""
        SELECT je.date, COALESCE(SUM(jl.credit-jl.debit),0) amount
        FROM journal_lines jl
        JOIN journal_entries je ON jl.entry_id=je.id
        WHERE je.status='posted' AND jl.account_name='Sales Revenue'
          AND je.date BETWEEN ? AND ?
        GROUP BY je.date
    """, (chart_days[0], chart_days[-1])).fetchall()}
    purchases_by_day = {r['date']: float(r['amount'] or 0) for r in db.execute("""
        SELECT je.date, COALESCE(SUM(sm.qty*sm.rate),0) amount
        FROM stock_movements sm
        JOIN journal_entries je ON sm.entry_id=je.id
        WHERE je.status='posted' AND sm.movement_type='in'
          AND je.date BETWEEN ? AND ?
        GROUP BY je.date
    """, (chart_days[0], chart_days[-1])).fetchall()}
    cash_flow = {r['date']: float(r['amount'] or 0) for r in db.execute("""
        SELECT je.date, COALESCE(SUM(jl.debit-jl.credit),0) amount
        FROM journal_lines jl
        JOIN journal_entries je ON jl.entry_id=je.id
        JOIN accounts a ON a.id=jl.account_id
        WHERE je.status='posted'
          AND (a.cash_bank=1 OR a.name='Cash in Hand' OR a.name LIKE 'Bank -%' OR lower(a.name) LIKE '%bank%')
          AND je.date BETWEEN ? AND ?
        GROUP BY je.date
    """, (chart_days[0], chart_days[-1])).fetchall()}
    db.close()
    return jsonify({'today_sales':t_sales,'today_purchases':t_pur,'month_sales':m_sales,
        'gross_profit':gross_profit,'net_profit':net_profit,'monthly_expenses':m_expense,'cash_balance':total_cash,'bank_detail':banks,
        'receivables':recv,'payables':payb,'stock_value':stk_val,
        'charts':{
            'days':chart_days,
            'sales':[sales_by_day.get(day,0) for day in chart_days],
            'purchases':[purchases_by_day.get(day,0) for day in chart_days],
            'cash_flow':[cash_flow.get(day,0) for day in chart_days],
            'monthly_profit':net_profit
        },
        'recent':recent,'low_stock':low_stk})

@app.route('/api/ledger')
def ledger():
    db  = get_db()
    acc = request.args.get('account','')
    pty = request.args.get('party','')
    lim = int(request.args.get('limit',200))
    if acc:
        rows = db.execute("SELECT jl.*,je.date,je.description,je.entry_type,je.status FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND jl.account_name LIKE ? ESCAPE '\\' ORDER BY je.date ASC,jl.id ASC LIMIT ?",(f'%{like_escape(acc)}%',lim)).fetchall()
    elif pty:
        rows = db.execute("SELECT jl.*,je.date,je.description,je.entry_type FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND (jl.party_name=? OR jl.account_name LIKE ?) ORDER BY je.date ASC,jl.id ASC LIMIT ?",(pty,f'%{pty} Ledger%',lim)).fetchall()
    else:
        rows = db.execute("SELECT jl.*,je.date,je.description,je.entry_type,je.status FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' ORDER BY je.date DESC,jl.id DESC LIMIT ?",(lim,)).fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

def reverse_entry(db, eid, reversal_date=None):
    entry = db.execute("SELECT * FROM journal_entries WHERE id=? AND status='posted'", (eid,)).fetchone()
    if not entry:
        raise ValueError('Posted entry nahi mili')
    if entry['entry_type'] == 'reversal':
        raise ValueError('Reversal voucher ko dobara reverse nahi kar sakte')
    existing_reversal = db.execute("SELECT id FROM journal_entries WHERE reversed_entry_id=? AND status='posted' LIMIT 1", (eid,)).fetchone()
    if existing_reversal:
        raise ValueError('Ye voucher pehle hi reverse ho chuka hai')
    today = validate_posting_date(db, reversal_date or datetime.date.today().isoformat())
    tax_data = {}
    try:
        tax_data = json.loads(entry['tax_data'] or '{}') if 'tax_data' in entry.keys() else {}
    except Exception:
        tax_data = {}
    if tax_data:
        tax_data['reversal_of_type'] = entry['entry_type']
        tax_data['reversal_of_voucher'] = entry['voucher_no']
    rev_id = db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,status,original_text,voucher_no,reversed_entry_id,tax_data) VALUES(?,?,?,?,?,?,?,?,?)",
        (today,'Reversal: '+entry['description'],'reversal',entry['total_amount'],'posted',f"reverses entry #{eid}",next_voucher_no(db,'reversal',today),eid,json.dumps(tax_data or {}))).lastrowid
    if tax_data:
        if entry['entry_type'] == 'sale':
            note_type = 'credit_note'
        elif entry['entry_type'] == 'purchase':
            note_type = 'debit_note'
        else:
            note_type = 'adjustment_note'
        ensure_tax_identity(db, rev_id, note_type, today, eid, entry['voucher_no'] or '', f"Reversal of {entry['voucher_no'] or eid}")
    lines = db.execute("SELECT * FROM journal_lines WHERE entry_id=?", (eid,)).fetchall()
    for line in lines:
        dr = float(line['debit'] or 0)
        cr = float(line['credit'] or 0)
        db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
            (rev_id,line['account_id'],line['account_name'],cr,dr,line['party_name']))
        db.execute("UPDATE accounts SET balance=balance-?+? WHERE id=?",(dr,cr,line['account_id']))
    moves = db.execute("SELECT * FROM stock_movements WHERE entry_id=?", (eid,)).fetchall()
    for m in moves:
        qty = float(m['qty'])
        rev_type = 'out' if m['movement_type'] == 'in' else 'in'
        if m['movement_type'] == 'in':
            db.execute("UPDATE items SET qty_on_hand=qty_on_hand-? WHERE id=?", (qty, m['item_id']))
        else:
            db.execute("UPDATE items SET qty_on_hand=qty_on_hand+? WHERE id=?", (qty, m['item_id']))
        db.execute("INSERT INTO stock_movements(item_id,item_name,movement_type,qty,rate,party_name,entry_id,date) VALUES(?,?,?,?,?,?,?,?)",
            (m['item_id'],m['item_name'],rev_type,qty,float(m['rate'] or 0),m['party_name'],rev_id,today))
    party_name = db.execute("SELECT DISTINCT party_name FROM journal_lines WHERE entry_id=? AND party_name!=''", (eid,)).fetchone()
    if party_name and party_name['party_name']:
        lines_for_delta=[dict(x) for x in db.execute("SELECT account_name AS account,debit,credit FROM journal_lines WHERE entry_id=?", (eid,)).fetchall()]
        delta=party_balance_delta(entry['entry_type'],float(entry['total_amount'] or 0),party_name['party_name'],lines_for_delta)
        if delta:
            db.execute("UPDATE parties SET balance=balance-? WHERE name=?", (delta, party_name['party_name']))
    return rev_id

@app.route('/api/vouchers/<int:eid>')
def voucher_detail(eid):
    db=get_db()
    entry=db.execute("SELECT * FROM journal_entries WHERE id=?", (eid,)).fetchone()
    if not entry:
        db.close(); return jsonify({'error':'Voucher not found'}),404
    try:
        tax = json.loads(entry['tax_data'] or '{}') if 'tax_data' in entry.keys() else {}
    except Exception:
        tax = {}
    lines=db.execute("SELECT * FROM journal_lines WHERE entry_id=? ORDER BY id", (eid,)).fetchall()
    moves=db.execute("SELECT * FROM stock_movements WHERE entry_id=? ORDER BY id", (eid,)).fetchall()
    challans=db.execute("SELECT * FROM cpr_challans WHERE entry_id=? ORDER BY id DESC", (eid,)).fetchall()
    company=db.execute("SELECT * FROM company LIMIT 1").fetchone()
    party_name = next((r['party_name'] for r in lines if r['party_name']), '')
    party = db.execute("SELECT * FROM parties WHERE name=? LIMIT 1", (party_name,)).fetchone() if party_name else None
    db.close()
    return jsonify({
        'entry':dict(entry),
        'lines':[dict(r) for r in lines],
        'stock_movements':[dict(r) for r in moves],
        'challans':[dict(r) for r in challans],
        'company':dict(company) if company else None,
        'party':dict(party) if party else None,
        'tax':tax
    })

@app.route('/api/vouchers/by-no/<path:vno>')
def voucher_by_no(vno):
    db=get_db()
    row=db.execute("SELECT id FROM journal_entries WHERE voucher_no=?", (vno,)).fetchone()
    db.close()
    if not row:
        return jsonify({'error':'Voucher not found'}),404
    return voucher_detail(row['id'])

@app.route('/api/vouchers/<int:eid>/wht', methods=['PATCH','POST'])
def voucher_wht_update(eid):
    if not can_write():
        return jsonify({'error':'Accountant/Admin role required'}),403
    d=request.json or {}
    fields = {
        'wht_certificate_no': (d.get('wht_certificate_no') or '').strip(),
        'wht_cpr_no': (d.get('wht_cpr_no') or '').strip(),
        'wht_payment_date': (d.get('wht_payment_date') or '').strip(),
        'wht_section': (d.get('wht_section') or '').strip(),
        'wht_notes': (d.get('wht_notes') or '').strip(),
    }
    db=get_db()
    try:
        row=db.execute("SELECT id FROM journal_entries WHERE id=?", (eid,)).fetchone()
        if not row:
            raise ValueError('Voucher not found')
        db.execute("""
            UPDATE journal_entries
            SET wht_certificate_no=?, wht_cpr_no=?, wht_payment_date=?, wht_section=?, wht_notes=?
            WHERE id=?
        """, (
            fields['wht_certificate_no'], fields['wht_cpr_no'], fields['wht_payment_date'],
            fields['wht_section'], fields['wht_notes'], eid
        ))
        db.commit()
        entry=db.execute("SELECT * FROM journal_entries WHERE id=?", (eid,)).fetchone()
        db.close()
        return jsonify({'ok':True,'entry':dict(entry)})
    except Exception as e:
        db.rollback(); db.close()
        return jsonify({'error':str(e)}),400

@app.route('/api/vouchers/<int:eid>/reverse',methods=['POST'])
def reverse_voucher(eid):
    if current_role() != 'admin':
        return jsonify({'error':'Admin role required'}),403
    db=get_db()
    try:
        d=request.json or {}
        rev_id=reverse_entry(db,eid,d.get('date'))
        recalc_inventory_costs(db)
        recalc_party_balances(db)
        db.commit(); db.close()
        return jsonify({'ok':True,'reversal_id':rev_id})
    except Exception as e:
        db.rollback(); db.close()
        return jsonify({'error':str(e)}),400

@app.route('/api/vouchers/reverse-by-no',methods=['POST'])
def reverse_voucher_by_no():
    if current_role() != 'admin':
        return jsonify({'error':'Admin role required'}),403
    d=request.json or {}
    vno=(d.get('voucher_no') or '').strip()
    if not vno:
        return jsonify({'error':'Voucher number required'}),400
    db=get_db()
    try:
        row=db.execute("SELECT id FROM journal_entries WHERE voucher_no=?", (vno,)).fetchone()
        if not row:
            raise ValueError('Voucher not found')
        rev_id=reverse_entry(db,row['id'],d.get('date'))
        recalc_inventory_costs(db)
        recalc_party_balances(db)
        db.commit(); db.close()
        return jsonify({'ok':True,'voucher_no':vno,'reversal_id':rev_id})
    except Exception as e:
        db.rollback(); db.close()
        return jsonify({'error':str(e)}),400

@app.route('/api/accounts', methods=['GET','POST'])
def accounts():
    db = get_db()
    if request.method=='POST':
        d=request.json
        try:
            name=(d.get('name') or '').strip()
            acc_type=d['type']
            cash_bank=1 if (d.get('cash_bank') or (acc_type=='Asset' and name_suggests_cash_bank(name))) else 0
            db.execute("INSERT OR IGNORE INTO accounts(code,name,type,cash_bank) VALUES(?,?,?,?)",(d.get('code',''),name,acc_type,cash_bank))
            db.execute("UPDATE accounts SET code=?,type=?,cash_bank=? WHERE name=? AND (is_system=0 OR is_system IS NULL)",
                (d.get('code',''),acc_type,cash_bank,name))
            db.commit(); db.close(); return jsonify({'ok':True})
        except Exception as e:
            db.close(); return jsonify({'error':str(e)}),400
    rows = db.execute("SELECT * FROM accounts ORDER BY code NULLS LAST,name").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/accounts/<int:aid>/ledger')
def account_ledger(aid):
    db  = get_db()
    acc = db.execute("SELECT * FROM accounts WHERE id=?",(aid,)).fetchone()
    if not acc: db.close(); return jsonify({'error':'Not found'}),404
    rows = db.execute("SELECT jl.debit,jl.credit,jl.party_name,je.date,je.description,je.entry_type FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND jl.account_id=? ORDER BY je.date ASC,jl.id ASC",(aid,)).fetchall()
    running=0.0; result=[]
    atype = acc['type']
    for r in rows:
        dr,cr=float(r['debit']),float(r['credit'])
        running += (dr-cr) if atype in ('Asset','Expense') else (cr-dr)
        result.append({**dict(r),'running_balance':round(running,2)})
    db.close(); return jsonify({'account':dict(acc),'ledger':result})

@app.route('/api/parties',methods=['GET','POST'])
def parties():
    db=get_db()
    if request.method=='POST':
        d=request.json
        try:
            db.execute("INSERT OR IGNORE INTO parties(name,type,phone,ntn,strn,cnic,tax_status,sales_tax_registered,province,wht_applicable,tax_notes) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (d['name'],d['type'],d.get('phone',''),d.get('ntn',''),d.get('strn',''),d.get('cnic',''),d.get('tax_status','filer'),1 if d.get('sales_tax_registered') else 0,d.get('province',''),1 if d.get('wht_applicable') else 0,d.get('tax_notes','')))
            db.execute("UPDATE parties SET type=?,phone=?,ntn=?,strn=?,cnic=?,tax_status=?,sales_tax_registered=?,province=?,wht_applicable=?,tax_notes=? WHERE name=?",
                (d['type'],d.get('phone',''),d.get('ntn',''),d.get('strn',''),d.get('cnic',''),d.get('tax_status','filer'),1 if d.get('sales_tax_registered') else 0,d.get('province',''),1 if d.get('wht_applicable') else 0,d.get('tax_notes',''),d['name']))
            db.commit(); db.close(); return jsonify({'ok':True})
        except Exception as e:
            db.close(); return jsonify({'error':str(e)}),400
    ptype=request.args.get('type','')
    if ptype:
        rows=db.execute("SELECT * FROM parties WHERE type IN (?,?) ORDER BY name",(ptype,'both')).fetchall()
    else:
        rows=db.execute("SELECT * FROM parties ORDER BY name").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/parties/<int:pid>',methods=['PATCH','POST'])
def update_party(pid):
    db=get_db()
    d=request.json or {}
    row=db.execute("SELECT * FROM parties WHERE id=?", (pid,)).fetchone()
    if not row:
        db.close(); return jsonify({'error':'Party not found'}),404
    fields=['type','phone','ntn','strn','cnic','tax_status','province','tax_notes']
    updates=[]
    vals=[]
    for f in fields:
        if f in d:
            updates.append(f"{f}=?")
            vals.append(d.get(f,''))
    for f in ['sales_tax_registered','wht_applicable']:
        if f in d:
            updates.append(f"{f}=?")
            vals.append(1 if d.get(f) else 0)
    if updates:
        vals.append(pid)
        db.execute("UPDATE parties SET "+",".join(updates)+" WHERE id=?", vals)
        db.commit()
    updated=db.execute("SELECT * FROM parties WHERE id=?", (pid,)).fetchone()
    db.close()
    return jsonify({'ok':True,'party':dict(updated)})

@app.route('/api/parties/<int:pid>/ledger')
def party_ledger(pid):
    db=get_db()
    p=db.execute("SELECT * FROM parties WHERE id=?",(pid,)).fetchone()
    if not p: db.close(); return jsonify({'error':'Not found'}),404
    ledger_account = f"{p['name']} Ledger"
    rows=db.execute("""
        SELECT jl.debit,jl.credit,jl.account_name,jl.party_name,
               je.id AS entry_id,je.date,je.voucher_no,je.reference_no,je.description,je.entry_type,
               je.total_amount,je.tax_data,je.tax_doc_no,je.tax_uuid,je.tax_doc_type
        FROM journal_lines jl
        JOIN journal_entries je ON jl.entry_id=je.id
        WHERE je.status='posted'
          AND (
            jl.account_name=?
            OR (
              jl.party_name=?
              AND NOT EXISTS (
                SELECT 1 FROM journal_lines pl
                WHERE pl.entry_id=je.id AND pl.account_name=?
              )
            )
          )
        ORDER BY je.date ASC,jl.id ASC
    """,(ledger_account,p['name'],ledger_account)).fetchall()
    running=0.0; result=[]
    for r in rows:
        dr,cr=float(r['debit']),float(r['credit'])
        # For vendor: credit means we owe more; debit means payment
        # For customer: debit means they owe us; credit means received
        ptype=p['type']
        if ptype=='vendor': running+=cr-dr
        else: running+=dr-cr
        result.append({**dict(r),'running_balance':round(running,2)})
    db.close(); return jsonify({'party':dict(p),'ledger':result})

@app.route('/api/parties/similar',methods=['POST'])
def similar_parties():
    name=request.json.get('name','').strip()
    if not name: return jsonify([])
    db=get_db()
    all_p=db.execute("SELECT id,name,type,balance FROM parties").fetchall()
    db.close()
    matches=[]
    for p in all_p:
        sim=name_sim(name,p['name'])
        if sim>=0.75:
            matches.append({'id':p['id'],'name':p['name'],'type':p['type'],'balance':p['balance'],'similarity':round(sim*100)})
    matches.sort(key=lambda x:x['similarity'],reverse=True)
    return jsonify(matches[:10])

@app.route('/api/accounts/balance',methods=['POST'])
def check_balance():
    d=request.json; name=d.get('account',''); amount=float(d.get('amount',0))
    db=get_db()
    acc=(db.execute("SELECT name,balance FROM accounts WHERE name=?",(name,)).fetchone() or
         db.execute("SELECT name,balance FROM accounts WHERE name LIKE ? ORDER BY is_system DESC LIMIT 1",(f'%{name}%',)).fetchone())
    db.close()
    if not acc: return jsonify({'found':False,'balance':0,'sufficient':True})
    bal=float(acc['balance'])
    return jsonify({'found':True,'account':acc['name'],'balance':bal,'required':amount,'sufficient':bal>=amount,'shortfall':max(0,amount-bal)})

@app.route('/api/items')
def items():
    db=get_db()
    rows=db.execute("SELECT * FROM items ORDER BY name").fetchall(); db.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/items/<int:iid>', methods=['PATCH','POST'])
def update_item(iid):
    db=get_db()
    d=request.json or {}
    item=db.execute("SELECT * FROM items WHERE id=?", (iid,)).fetchone()
    if not item:
        db.close(); return jsonify({'error':'Item not found'}),404
    try:
        fields=['category','sale_rate','purchase_rate','min_qty','tax_category','sales_tax_rate','wht_sale_rate','wht_purchase_rate','fed_rate','tax_inclusive','is_service','hs_code','sro_ref','fbr_item_code','tax_profile_notes']
        updates=[]
        vals=[]
        for f in fields:
            if f in d:
                updates.append(f"{f}=?")
                vals.append(1 if f in ('tax_inclusive','is_service') and d.get(f) else d.get(f))
        if updates:
            vals.append(iid)
            db.execute("UPDATE items SET "+",".join(updates)+" WHERE id=?", vals)
        db.commit(); db.close(); return jsonify({'ok':True})
    except Exception as e:
        db.rollback(); db.close(); return jsonify({'error':str(e)}),400

@app.route('/api/items/similar',methods=['POST'])
def similar_items():
    name=(request.json or {}).get('name','').strip()
    if not name:
        return jsonify([])
    db=get_db()
    rows=db.execute("SELECT id,name,unit,qty_on_hand,purchase_rate FROM items WHERE is_service=0").fetchall()
    db.close()
    key=norm_item_name(name)
    raw_key=name.lower().strip()
    matches=[]
    for item in rows:
        item_raw=str(item['name'] or '').lower().strip()
        item_key=norm_item_name(item['name'])
        if raw_key == item_raw:
            sim = 1.0
        elif key and key == item_key:
            sim = 0.95
        else:
            sim=name_sim(key,item_key)
        if sim>=0.75:
            matches.append({
                'id':item['id'],
                'name':item['name'],
                'unit':item['unit'],
                'qty_on_hand':item['qty_on_hand'],
                'purchase_rate':item['purchase_rate'],
                'similarity':round(sim*100)
            })
    matches.sort(key=lambda x:x['similarity'],reverse=True)
    return jsonify(matches[:10])

def suggest_tax_classification(name, description='', category=''):
    text = f"{name or ''} {description or ''} {category or ''}".lower()
    rules = [
        (['laptop','computer','desktop','pc','macbook'], '8471', 'standard', 18, 'Computer/processing equipment. Verify exact HS sub-code before filing.'),
        (['printer','scanner'], '8443', 'standard', 18, 'Printing/scanning equipment. Verify model-specific HS code.'),
        (['mouse','keyboard'], '8471', 'standard', 18, 'Computer input/accessory. Verify exact HS sub-code.'),
        (['monitor','lcd','led display'], '8528', 'standard', 18, 'Display/monitor category. Verify exact HS sub-code.'),
        (['router','switch','network'], '8517', 'standard', 18, 'Network/telecom equipment. Verify exact HS sub-code.'),
        (['service','consulting','repair','maintenance','software service'], '', 'service', 0, 'Service tax is provincial and case-specific; set province/service rate manually.'),
        (['medicine','pharma','medical'], '', 'zero_rated', 0, 'Possible special schedule item; attach SRO/reference after verification.'),
        (['export'], '', 'zero_rated', 0, 'Export/zero-rated treatment needs documentation and SRO/reference.'),
    ]
    for keys, hs, cat, rate, note in rules:
        if any(k in text for k in keys):
            return {
                'hs_code': hs,
                'sro_ref': '',
                'fbr_item_code': '',
                'tax_category': cat,
                'sales_tax_rate': rate,
                'confidence': 0.72 if hs else 0.55,
                'notes': note + ' FBR/SRO rates change, so verify before filing.'
            }
    return {
        'hs_code': '',
        'sro_ref': '',
        'fbr_item_code': '',
        'tax_category': 'standard',
        'sales_tax_rate': 18,
        'confidence': 0.35,
        'notes': 'Generic taxable suggestion only. Set exact HS/SRO/FBR item code after verification.'
    }

@app.route('/api/items/classify-tax', methods=['POST'])
def item_tax_classify():
    d=request.json or {}
    return jsonify(suggest_tax_classification(d.get('name'), d.get('description'), d.get('category')))

@app.route('/api/items/<int:iid>/tax-classification', methods=['POST','PATCH'])
def item_tax_classification_update(iid):
    if not can_write():
        return jsonify({'error':'Accountant/Admin role required'}),403
    db=get_db()
    d=request.json or {}
    try:
        item=db.execute("SELECT * FROM items WHERE id=?", (iid,)).fetchone()
        if not item:
            raise ValueError('Item not found')
        fields=['hs_code','sro_ref','fbr_item_code','tax_profile_notes','tax_category','sales_tax_rate','wht_sale_rate','wht_purchase_rate','fed_rate','tax_inclusive']
        updates=[]; vals=[]
        for f in fields:
            if f in d:
                updates.append(f"{f}=?")
                vals.append(1 if f == 'tax_inclusive' and d.get(f) else d.get(f))
        if updates:
            vals.append(iid)
            db.execute("UPDATE items SET "+",".join(updates)+" WHERE id=?", vals)
        db.commit()
        row=db.execute("SELECT * FROM items WHERE id=?", (iid,)).fetchone()
        db.close()
        return jsonify({'ok':True,'item':dict(row)})
    except Exception as e:
        db.rollback(); db.close()
        return jsonify({'error':str(e)}),400

@app.route('/api/items/<int:iid>/movements')
def item_movements(iid):
    db=get_db()
    item=db.execute("SELECT * FROM items WHERE id=?",(iid,)).fetchone()
    if not item: db.close(); return jsonify({'error':'Not found'}),404
    rows=db.execute("SELECT sm.*,je.description,je.status FROM stock_movements sm LEFT JOIN journal_entries je ON sm.entry_id=je.id WHERE sm.item_id=? AND COALESCE(je.status,'posted')='posted' ORDER BY sm.date ASC,sm.id ASC",(iid,)).fetchall()
    running=0.0; result=[]
    for r in rows:
        running+=r['qty'] if r['movement_type']=='in' else -r['qty']
        result.append({**dict(r),'balance_qty':round(running,2)})
    db.close(); return jsonify({'item':dict(item),'movements':result})

@app.route('/api/bom',methods=['GET','POST'])
def bom():
    db=get_db()
    if request.method=='POST':
        d=request.json or {}
        product=(d.get('product_name') or '').strip()
        lines=d.get('lines') or []
        if not product or not lines:
            db.close(); return jsonify({'error':'Product aur raw materials zaroori hain'}),400
        try:
            db.execute("INSERT OR IGNORE INTO bom(product_name,output_unit,sale_rate,notes) VALUES(?,?,?,?)",
                (product,d.get('output_unit','units'),float(d.get('sale_rate') or 0),d.get('notes','')))
            bom_id=db.execute("SELECT id FROM bom WHERE product_name=?", (product,)).fetchone()['id']
            db.execute("UPDATE bom SET output_unit=?,sale_rate=?,notes=? WHERE id=?",
                (d.get('output_unit','units'),float(d.get('sale_rate') or 0),d.get('notes',''),bom_id))
            db.execute("DELETE FROM bom_lines WHERE bom_id=?", (bom_id,))
            for line in lines:
                item_name=(line.get('item_name') or '').strip()
                qty=float(line.get('qty') or 0)
                if not item_name or qty<=0:
                    continue
                item=upsert_stock_item(db,item_name,line.get('unit','units'),0)
                db.execute("INSERT INTO bom_lines(bom_id,item_id,item_name,qty,unit) VALUES(?,?,?,?,?)",
                    (bom_id,item['id'],item['name'],qty,line.get('unit') or item['unit'] or 'units'))
            db.commit(); db.close()
            return jsonify({'ok':True,'id':bom_id})
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    rows=[]
    for b in db.execute("SELECT * FROM bom ORDER BY product_name").fetchall():
        lines=[dict(x) for x in db.execute("SELECT * FROM bom_lines WHERE bom_id=? ORDER BY id",(b['id'],)).fetchall()]
        cost=0
        for line in lines:
            item=db.execute("SELECT purchase_rate FROM items WHERE id=?", (line['item_id'],)).fetchone()
            cost+=float(line['qty'] or 0)*float(item['purchase_rate'] if item else 0)
        rows.append({**dict(b),'lines':lines,'unit_cost':round(cost,2)})
    db.close(); return jsonify(rows)

@app.route('/api/production-orders',methods=['GET','POST'])
def production_orders():
    db=get_db()
    if request.method=='POST':
        d=request.json or {}
        bom_id=int(d.get('bom_id') or 0)
        qty=float(d.get('qty') or 0)
        date=d.get('date') or datetime.date.today().isoformat()
        if bom_id<=0 or qty<=0:
            db.close(); return jsonify({'error':'BOM aur production qty zaroori hain'}),400
        try:
            date = validate_posting_date(db,date)
            b=db.execute("SELECT * FROM bom WHERE id=?", (bom_id,)).fetchone()
            if not b:
                raise ValueError('BOM nahi mila')
            lines=db.execute("SELECT * FROM bom_lines WHERE bom_id=?", (bom_id,)).fetchall()
            if not lines:
                raise ValueError('BOM mein raw material lines nahi hain')
            total_cost=0
            raw=[]
            for line in lines:
                need=float(line['qty'] or 0)*qty
                item=find_item_by_name(db,line['item_name'])
                available=float(item['qty_on_hand'] or 0) if item else 0
                if not item or available < need:
                    raise ValueError(f"Stock insufficient! {line['item_name']} available: {available}, required: {need}")
                rate=float(item['purchase_rate'] or 0)
                total_cost+=need*rate
                raw.append((item,need,rate,line['item_name']))
            total_cost=round(total_cost,2)
            stock_id=get_or_create_account(db,'Stock / Inventory','Asset')
            eid=db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no) VALUES(?,?,?,?,?)",
                (date,f"Production: {qty:g} {b['product_name']}",'production',total_cost,next_voucher_no(db,'production',date))).lastrowid
            db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
                (eid,stock_id,'Stock / Inventory',total_cost,0,'Production'))
            db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name) VALUES(?,?,?,?,?,?)",
                (eid,stock_id,'Stock / Inventory',0,total_cost,'Production'))
            for item,need,rate,_name in raw:
                db.execute("UPDATE items SET qty_on_hand=qty_on_hand-? WHERE id=?", (need,item['id']))
                db.execute("INSERT INTO stock_movements(item_id,item_name,movement_type,qty,rate,party_name,entry_id,date) VALUES(?,?,?,?,?,?,?,?)",
                    (item['id'],item['name'],'out',need,rate,'Production',eid,date))
            if any(str(nm or '').strip().lower()==str(b['product_name'] or '').strip().lower() for *_ ,nm in raw):
                raise ValueError(f"BOM ghalat hai: '{b['product_name']}' khud apna raw material nahi ho sakta.")
            finished=upsert_stock_item(db,b['product_name'],b['output_unit'],total_cost/qty if qty else 0)
            db.execute("UPDATE items SET qty_on_hand=qty_on_hand+?, purchase_rate=? WHERE id=?",
                (qty,total_cost/qty if qty else 0,finished['id']))
            db.execute("INSERT INTO stock_movements(item_id,item_name,movement_type,qty,rate,party_name,entry_id,date) VALUES(?,?,?,?,?,?,?,?)",
                (finished['id'],finished['name'],'in',qty,total_cost/qty if qty else 0,'Production',eid,date))
            po_id=db.execute("INSERT INTO production_orders(date,bom_id,product_name,qty,total_cost,entry_id) VALUES(?,?,?,?,?,?)",
                (date,bom_id,b['product_name'],qty,total_cost,eid)).lastrowid
            recalc_inventory_costs(db)
            recalc_party_balances(db)
            db.commit(); db.close()
            return jsonify({'ok':True,'id':po_id,'entry_id':eid,'total_cost':total_cost})
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    rows=db.execute("SELECT po.*,je.voucher_no FROM production_orders po LEFT JOIN journal_entries je ON je.id=po.entry_id ORDER BY po.id DESC").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/recipes',methods=['GET','POST'])
def recipes():
    db=get_db()
    if request.method=='POST':
        d=request.json or {}
        name=(d.get('name') or '').strip()
        if not name:
            db.close(); return jsonify({'error':'Recipe name zaroori hai'}),400
        ingredients=d.get('ingredients') or []
        cost=sum(float(x.get('qty') or 0)*float(x.get('rate') or 0) for x in ingredients)
        try:
            db.execute("INSERT OR IGNORE INTO recipes(name) VALUES(?)",(name,))
            db.execute("UPDATE recipes SET ingredients=?,cost=?,sale_price=? WHERE name=?",
                (json.dumps(ingredients),round(cost,2),float(d.get('sale_price') or 0),name))
            db.commit(); db.close(); return jsonify({'ok':True})
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    rows=[]
    for r in db.execute("SELECT * FROM recipes ORDER BY name").fetchall():
        d=dict(r)
        try: d['ingredients']=json.loads(d.get('ingredients') or '[]')
        except Exception: d['ingredients']=[]
        rows.append(d)
    db.close(); return jsonify(rows)

@app.route('/api/employees',methods=['GET','POST'])
def employees():
    db=get_db()
    if request.method=='POST':
        d=request.json
        db.execute("INSERT OR IGNORE INTO employees(name,designation,basic_salary,joining_date) VALUES(?,?,?,?)",
            (d['name'],d.get('designation',''),d.get('basic_salary',0),d.get('joining_date','')))
        db.commit(); db.close(); return jsonify({'ok':True})
    rows=db.execute("SELECT * FROM employees ORDER BY name").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/payroll/summary')
def payroll_summary():
    db=get_db()
    start=request.args.get('from') or datetime.date.today().replace(day=1).isoformat()
    end=request.args.get('to') or datetime.date.today().isoformat()
    try:
        s_d=datetime.date.fromisoformat(start); e_d=datetime.date.fromisoformat(end)
        months_in_range=max(1,(e_d.year-s_d.year)*12+(e_d.month-s_d.month)+1)
    except ValueError:
        months_in_range=1
    employees=db.execute("SELECT * FROM employees ORDER BY name").fetchall()
    result=[]
    total_basic=0
    total_paid=0
    total_balance=0
    for e in employees:
        paid_row=db.execute("""
            SELECT COALESCE(SUM(total_amount),0) AS paid
            FROM (
                SELECT DISTINCT je.id, je.total_amount
                FROM journal_entries je
                JOIN journal_lines jl ON jl.entry_id=je.id
                WHERE je.status='posted'
                  AND je.entry_type='salary'
                  AND jl.party_name=?
                  AND je.date BETWEEN ? AND ?
            )
        """,(e['name'],start,end)).fetchone()
        history=db.execute("""
            SELECT je.date,je.description,je.total_amount,
                   (SELECT jl2.account_name FROM journal_lines jl2 WHERE jl2.entry_id=je.id AND jl2.credit>0 LIMIT 1) AS paid_from
            FROM journal_entries je
            JOIN journal_lines jl ON jl.entry_id=je.id
            WHERE je.status='posted'
              AND je.entry_type='salary'
              AND jl.party_name=?
              AND je.date BETWEEN ? AND ?
            GROUP BY je.id
            ORDER BY je.date DESC, je.id DESC
        """,(e['name'],start,end)).fetchall()
        basic=float(e['basic_salary'] or 0)
        paid=float(paid_row['paid'] or 0)
        # Expected salary must scale with the requested range, otherwise a
        # three month report compared three months of payments against one
        # month of salary.
        expected=round(basic*months_in_range,2)
        balance=max(0,expected-paid)
        total_basic+=expected
        total_paid+=paid
        total_balance+=balance
        row=dict(e)
        row.update({'paid_this_month':round(paid,2),'balance_this_month':round(balance,2),'history':[dict(h) for h in history]})
        result.append(row)
    db.close()
    return jsonify({'from':start,'to':end,'months_in_range':months_in_range,'employees':result,
        'total_basic':round(total_basic,2),'total_paid':round(total_paid,2),'total_balance':round(total_balance,2)})

@app.route('/api/assets',methods=['GET','POST'])
def fixed_assets():
    db=get_db()
    if request.method=='POST':
        d=request.json; cost=float(d.get('cost',0))
        today=(d.get('date') or d.get('purchase_date') or datetime.date.today().isoformat())
        try:
            today=validate_posting_date(db, today)
            via=d.get('via','cash')
            cr_acc='Cash in Hand' if via=='cash' else d.get('bank_name','Bank - MCB')
            bal_row = db.execute("SELECT balance FROM accounts WHERE name=?", (cr_acc,)).fetchone()
            if bal_row and float(bal_row['balance']) < cost:
                db.close()
                return jsonify({'error': f'Insufficient balance! {cr_acc} available: ₨{float(bal_row["balance"]):,.0f}, required: ₨{cost:,.0f}'}), 400
        except ValueError as e:
            db.close()
            return jsonify({'error':str(e)}),400
        eid=db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no) VALUES(?,?,?,?,?)",
            (today,f"Asset Purchase: {d['name']}","asset",cost,next_voucher_no(db,'asset',today))).lastrowid
        fa_id=get_or_create_account(db,'Fixed Assets','Asset')
        cr_id=get_or_create_account(db,cr_acc)
        db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,fa_id,'Fixed Assets',cost,0))
        db.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(cost,fa_id))
        db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,cr_id,cr_acc,0,cost))
        db.execute("UPDATE accounts SET balance=balance-? WHERE id=?",(cost,cr_id))
        db.execute("INSERT INTO fixed_assets(name,category,purchase_date,cost,dep_method,dep_rate,book_value,entry_id) VALUES(?,?,?,?,?,?,?,?)",
            (d['name'],d.get('category','Equipment'),today,cost,d.get('dep_method','straight_line'),d.get('dep_rate',10),cost,eid))
        recalc_inventory_costs(db)
        recalc_party_balances(db)
        db.commit(); db.close(); return jsonify({'ok':True})
    rows=db.execute("SELECT * FROM fixed_assets ORDER BY purchase_date DESC").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/expenses')
def expenses():
    db=get_db()
    rows=db.execute("""SELECT je.id AS entry_id,je.date,je.voucher_no,je.description,je.total_amount,
        (SELECT jl1.account_name FROM journal_lines jl1 WHERE jl1.entry_id=je.id AND jl1.debit>0 ORDER BY jl1.debit DESC LIMIT 1) as account_name,
        (SELECT jl3.party_name FROM journal_lines jl3 WHERE jl3.entry_id=je.id AND jl3.party_name!='' LIMIT 1) as party_name,
        (SELECT jl2.account_name FROM journal_lines jl2 WHERE jl2.entry_id=je.id AND jl2.credit>0 LIMIT 1) as paid_from
        FROM journal_entries je
        WHERE je.status='posted' AND je.entry_type IN ('expense','salary')
        ORDER BY je.date DESC, je.id DESC LIMIT 100""").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/bank-cash')
def bank_cash():
    db=get_db()
    accs=bank_account_rows(db)
    db.close(); return jsonify([dict(a) for a in accs])

@app.route('/api/tax/settings', methods=['GET','POST'])
def tax_settings():
    db=get_db()
    if request.method=='POST':
        d=request.json or {}
        try:
            for rule in d.get('rules') or []:
                code=(rule.get('code') or '').strip()
                label=(rule.get('label') or code).strip()
                if not code or not label:
                    continue
                db.execute("""
                    INSERT OR IGNORE INTO tax_rules(code,label,rule_type,rate,account_name,effective_from,active,notes)
                    VALUES(?,?,?,?,?,?,?,?)
                """,(code,label,rule.get('rule_type','sales_tax'),float(rule.get('rate') or 0),rule.get('account_name',''),rule.get('effective_from','2026-07-01'),1 if rule.get('active',1) else 0,rule.get('notes','')))
                db.execute("""
                    UPDATE tax_rules SET label=?,rule_type=?,rate=?,account_name=?,effective_from=?,active=?,notes=?
                    WHERE code=?
                """,(label,rule.get('rule_type','sales_tax'),float(rule.get('rate') or 0),rule.get('account_name',''),rule.get('effective_from','2026-07-01'),1 if rule.get('active',1) else 0,rule.get('notes',''),code))
            db.commit()
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    company = db.execute("SELECT default_tax_rate FROM company LIMIT 1").fetchone()
    rules=[dict(r) for r in db.execute("SELECT * FROM tax_rules ORDER BY rule_type,code").fetchall()]
    db.close()
    return jsonify({'default_tax_rate':float(company['default_tax_rate'] or 0) if company else 0,'rules':rules})

@app.route('/api/tax/preview', methods=['POST'])
def tax_preview():
    db=get_db()
    txn=(request.json or {}).get('transaction') or request.json or {}
    try:
        txn['tax_enabled'] = True
        txn = sync_transaction_items(txn)
        summary = calculate_tax_summary(db, txn)
        db.close()
        return jsonify({'ok':True,'tax_summary':summary})
    except Exception as e:
        db.close(); return jsonify({'error':str(e)}),400

@app.route('/api/tax/cpr', methods=['GET','POST'])
def tax_cpr_register():
    db=get_db()
    if request.method == 'POST':
        if not can_write():
            db.close(); return jsonify({'error':'Accountant/Admin role required'}),403
        d=request.json or {}
        try:
            cid=d.get('id')
            entry_id=d.get('entry_id')
            voucher_no=(d.get('voucher_no') or '').strip()
            if entry_id and not voucher_no:
                row=db.execute("SELECT voucher_no FROM journal_entries WHERE id=?", (entry_id,)).fetchone()
                voucher_no=row['voucher_no'] if row else ''
            if voucher_no and not entry_id:
                row=db.execute("SELECT id FROM journal_entries WHERE voucher_no=?", (voucher_no,)).fetchone()
                entry_id=row['id'] if row else None
            cpr_no=(d.get('cpr_no') or '').strip()
            if not cpr_no:
                raise ValueError('CPR/challan number required')
            fields=(
                entry_id, voucher_no, cpr_no, (d.get('challan_type') or 'WHT').strip(),
                (d.get('tax_period') or '').strip(), (d.get('due_date') or '').strip(),
                (d.get('payment_date') or '').strip(), float(d.get('amount') or 0),
                (d.get('status') or 'pending').strip(), (d.get('bank_name') or '').strip(),
                (d.get('notes') or '').strip()
            )
            if cid:
                db.execute("""
                    UPDATE cpr_challans
                    SET entry_id=?, voucher_no=?, cpr_no=?, challan_type=?, tax_period=?, due_date=?,
                        payment_date=?, amount=?, status=?, bank_name=?, notes=?
                    WHERE id=?
                """, fields + (cid,))
            else:
                db.execute("""
                    INSERT INTO cpr_challans(entry_id,voucher_no,cpr_no,challan_type,tax_period,due_date,payment_date,amount,status,bank_name,notes)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)
                """, fields)
            if entry_id and cpr_no:
                db.execute("""
                    UPDATE journal_entries
                    SET wht_cpr_no=COALESCE(NULLIF(wht_cpr_no,''), ?),
                        wht_payment_date=COALESCE(NULLIF(wht_payment_date,''), ?)
                    WHERE id=?
                """, (cpr_no, (d.get('payment_date') or '').strip(), entry_id))
            db.commit()
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    frm=request.args.get('from','')
    to=request.args.get('to','')
    status=(request.args.get('status') or '').strip()
    q=(request.args.get('q') or '').strip()
    where=[]; args=[]
    if frm:
        where.append("COALESCE(payment_date,due_date,created_at) >= ?"); args.append(frm)
    if to:
        where.append("COALESCE(payment_date,due_date,created_at) <= ?"); args.append(to)
    if status:
        where.append("status=?"); args.append(status)
    if q:
        where.append("(cpr_no LIKE ? OR voucher_no LIKE ? OR challan_type LIKE ? OR notes LIKE ?)")
        args.extend([f"%{q}%"]*4)
    sql="SELECT * FROM cpr_challans"
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY COALESCE(due_date,payment_date,created_at) DESC, id DESC LIMIT 500"
    rows=[dict(r) for r in db.execute(sql,args).fetchall()]
    db.close()
    return jsonify(rows)

@app.route('/api/tax/notes', methods=['GET','POST'])
def tax_notes():
    db=get_db()
    if request.method == 'POST':
        if current_role() != 'admin':
            db.close(); return jsonify({'error':'Admin role required'}),403
        d=request.json or {}
        try:
            source=(d.get('source_voucher_no') or d.get('voucher_no') or '').strip()
            if not source:
                raise ValueError('Source voucher number required')
            src=db.execute("SELECT * FROM journal_entries WHERE voucher_no=? AND status='posted'", (source,)).fetchone()
            if not src:
                raise ValueError('Source voucher not found')
            rev_id=reverse_entry(db, src['id'], d.get('date'))
            note_type=(d.get('note_type') or '').strip()
            if note_type not in ('debit_note','credit_note','adjustment_note'):
                note_type = 'credit_note' if src['entry_type'] == 'sale' else 'debit_note' if src['entry_type'] == 'purchase' else 'adjustment_note'
            reason=(d.get('reason') or f"{note_type.replace('_',' ').title()} against {source}").strip()
            ensure_tax_identity(db, rev_id, note_type, d.get('date'), src['id'], source, reason)
            db.execute("UPDATE journal_entries SET tax_note_reason=? WHERE id=?", (reason, rev_id))
            recalc_inventory_costs(db)
            recalc_party_balances(db)
            db.commit()
            row=db.execute("SELECT id FROM journal_entries WHERE id=?", (rev_id,)).fetchone()
            db.close()
            return voucher_detail(row['id'])
        except Exception as e:
            db.rollback(); db.close(); return jsonify({'error':str(e)}),400
    rows=[dict(r) for r in db.execute("""
        SELECT id,date,voucher_no,entry_type,total_amount,description,tax_doc_type,tax_doc_no,tax_uuid,tax_note_reason,source_voucher_no
        FROM journal_entries
        WHERE status='posted' AND tax_doc_type IN ('debit_note','credit_note','adjustment_note')
        ORDER BY date DESC,id DESC LIMIT 300
    """).fetchall()]
    db.close()
    return jsonify(rows)

def build_tax_report(db, frm, to):
    rows=[dict(r) for r in db.execute("""
        SELECT je.id,je.date,je.voucher_no,je.reference_no,je.description,je.entry_type,je.total_amount,je.tax_data,
               je.wht_certificate_no,je.wht_cpr_no,je.wht_payment_date,je.wht_section,je.wht_notes,
               je.tax_uuid,je.tax_doc_type,je.tax_doc_no,je.tax_note_reason,je.source_voucher_no,je.source_entry_id
        FROM journal_entries je
        WHERE je.status='posted' AND je.date BETWEEN ? AND ? AND COALESCE(je.tax_data,'') NOT IN ('','{}')
        ORDER BY je.date DESC, je.id DESC
    """,(frm,to)).fetchall()]
    entries=[]
    totals={
        'gross_sales':0,'gross_purchases':0,'taxable_sales':0,'taxable_purchases':0,
        'exempt_sales':0,'exempt_purchases':0,'zero_rated_sales':0,'zero_rated_purchases':0,
        'output_sales_tax':0,'input_sales_tax':0,'fed_payable':0,
        'wht_receivable':0,'wht_payable':0,'net_sales_tax_payable':0
    }
    for r in rows:
        try:
            tax=json.loads(r.get('tax_data') or '{}')
        except Exception:
            tax={}
        if not tax:
            continue
        entry_type = r['entry_type']
        sign = 1
        if entry_type == 'reversal':
            entry_type = tax.get('reversal_of_type') or ''
            sign = -1
        base_amount = float(tax.get('base_amount') or 0)
        gross_invoice = float(tax.get('gross_invoice') or r.get('total_amount') or 0)
        taxable_base = 0
        exempt_base = 0
        zero_base = 0
        for line in tax.get('lines') or []:
            cat=(line.get('category') or 'standard').lower()
            base=float(line.get('base') or 0)
            if cat in ('exempt','no_tax'):
                exempt_base += base
            elif cat in ('zero','zero_rated'):
                zero_base += base
            else:
                taxable_base += base
        if not (tax.get('lines') or []):
            taxable_base = base_amount
        if entry_type=='sale':
            totals['gross_sales'] += sign * gross_invoice
            totals['taxable_sales'] += sign * taxable_base
            totals['exempt_sales'] += sign * exempt_base
            totals['zero_rated_sales'] += sign * zero_base
            totals['output_sales_tax'] += sign * float(tax.get('sales_tax') or 0)
            totals['fed_payable'] += sign * float(tax.get('fed') or 0)
            totals['wht_receivable'] += sign * float(tax.get('wht_amount') or 0)
        elif entry_type=='purchase':
            totals['gross_purchases'] += sign * gross_invoice
            totals['taxable_purchases'] += sign * taxable_base
            totals['exempt_purchases'] += sign * exempt_base
            totals['zero_rated_purchases'] += sign * zero_base
            totals['input_sales_tax'] += sign * float(tax.get('sales_tax') or 0)
            totals['wht_payable'] += sign * float(tax.get('wht_amount') or 0)
        entries.append({**r,'tax':tax,'effective_type':entry_type,'sign':sign})
    totals['net_sales_tax_payable']=round(totals['output_sales_tax']-totals['input_sales_tax']+totals['fed_payable'],2)
    totals['net_wht_payable']=round(totals['wht_payable']-totals['wht_receivable'],2)
    totals={k:round(v,2) for k,v in totals.items()}
    return {'from':frm,'to':to,'totals':totals,'entries':entries}

@app.route('/api/tax/report')
def tax_report():
    db=get_db()
    frm=request.args.get('from',datetime.date.today().replace(day=1).isoformat())
    to=request.args.get('to',datetime.date.today().isoformat())
    report=build_tax_report(db, frm, to)
    db.close()
    return jsonify(report)

@app.route('/api/tax/audit')
def tax_audit():
    db=get_db()
    frm=request.args.get('from',datetime.date.today().replace(day=1).isoformat())
    to=request.args.get('to',datetime.date.today().isoformat())
    report=build_tax_report(db, frm, to)
    party_issues=[]
    for p in db.execute("SELECT * FROM parties ORDER BY name").fetchall():
        issues=[]
        if not (p['ntn'] or p['cnic']):
            issues.append('NTN/CNIC missing')
        if int(p['sales_tax_registered'] or 0) and not p['strn']:
            issues.append('STRN missing while registered')
        if (p['tax_status'] or 'unknown') == 'unknown':
            issues.append('Filer status unknown')
        if int(p['wht_applicable'] or 0) and not (p['ntn'] or p['cnic']):
            issues.append('WHT marked but tax ID missing')
        if issues:
            party_issues.append({'id':p['id'],'name':p['name'],'type':p['type'],'issues':issues})
    item_issues=[]
    for i in db.execute("SELECT * FROM items ORDER BY name").fetchall():
        issues=[]
        cat=(i['tax_category'] or 'standard').lower()
        st=float(i['sales_tax_rate'] or 0)
        if cat == 'standard' and st <= 0:
            issues.append('Standard taxable item has 0% sales tax')
        if cat in ('exempt','zero','zero_rated','no_tax') and st > 0:
            issues.append('Exempt/zero/no-tax category has sales tax rate')
        if cat == 'service' and st <= 0:
            issues.append('Service item has 0% service tax')
        if not (i['tax_category'] or '').strip():
            issues.append('Tax category missing')
        if cat in ('standard','service') and not (i['hs_code'] or '').strip() and not int(i['is_service'] or 0):
            issues.append('HS code missing for taxable product')
        if cat in ('exempt','zero','zero_rated','no_tax') and not (i['sro_ref'] or '').strip():
            issues.append('SRO/reference missing for exempt/zero/no-tax item')
        if issues:
            item_issues.append({'id':i['id'],'name':i['name'],'category':cat,'issues':issues})
    voucher_warnings=[]
    for e in report['entries']:
        for w in (e.get('tax') or {}).get('warnings') or []:
            voucher_warnings.append({'voucher_no':e.get('voucher_no'),'date':e.get('date'),'type':e.get('effective_type') or e.get('entry_type'),'warning':w})
    checks=[
        {'name':'Party Tax Profiles','ok':len(party_issues)==0,'count':len(party_issues)},
        {'name':'Item Tax Profiles','ok':len(item_issues)==0,'count':len(item_issues)},
        {'name':'Voucher Warnings','ok':len(voucher_warnings)==0,'count':len(voucher_warnings)},
        {'name':'Tax Register Balance','ok':True,'count':len(report['entries'])},
    ]
    db.close()
    return jsonify({'from':frm,'to':to,'ok':all(c['ok'] for c in checks),'checks':checks,'party_issues':party_issues,'item_issues':item_issues,'voucher_warnings':voucher_warnings,'totals':report['totals']})

@app.route('/api/tax/export.csv')
def tax_export_csv():
    db=get_db()
    frm=request.args.get('from',datetime.date.today().replace(day=1).isoformat())
    to=request.args.get('to',datetime.date.today().isoformat())
    report=build_tax_report(db, frm, to)
    db.close()
    def cell(value):
        text=str(value if value is not None else '')
        # A description starting with = + - @ would execute as a formula in Excel.
        if text[:1] in ('=', '+', '-', '@', '\t', '\r'):
            text = "'" + text
        return '"' + text.replace('"','""') + '"'
    rows=[['Date','Voucher','Tax Doc Type','Tax Doc No','Tax UUID','Type','Description','Base','Sales Tax','FED','WHT','Gross','WHT Certificate','CPR No','WHT Payment Date','WHT Section','Reference','Sign']]
    for e in report['entries']:
        tax=e.get('tax') or {}
        sign=-1 if e.get('sign') == -1 else 1
        rows.append([
            e.get('date',''), e.get('voucher_no',''), e.get('tax_doc_type',''), e.get('tax_doc_no',''), e.get('tax_uuid',''), e.get('effective_type') or e.get('entry_type',''),
            e.get('description',''), sign*float(tax.get('base_amount') or 0),
            sign*float(tax.get('sales_tax') or 0), sign*float(tax.get('fed') or 0),
            sign*float(tax.get('wht_amount') or 0), sign*float(tax.get('gross_invoice') or e.get('total_amount') or 0),
            e.get('wht_certificate_no',''), e.get('wht_cpr_no',''), e.get('wht_payment_date',''),
            e.get('wht_section',''), e.get('reference_no',''), sign
        ])
    csv='\n'.join(','.join(cell(x) for x in row) for row in rows)
    filename=f'datanura-tax-register-{frm}-to-{to}.csv'
    return Response(csv, mimetype='text/csv', headers={'Content-Disposition':f'attachment; filename="{filename}"'})

@app.route('/api/reports/trial-balance')
def trial_balance():
    db=get_db()
    rows=db.execute("SELECT a.code,a.name,a.type,COALESCE(SUM(jl.debit),0) as total_debit,COALESCE(SUM(jl.credit),0) as total_credit,COALESCE(SUM(jl.debit-jl.credit),0) as net_balance FROM accounts a LEFT JOIN journal_lines jl ON a.id=jl.account_id JOIN journal_entries je ON je.id=jl.entry_id WHERE je.status='posted' GROUP BY a.id HAVING total_debit>0 OR total_credit>0 ORDER BY a.code NULLS LAST").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/reports/balance-sheet')
def balance_sheet():
    db=get_db()
    as_of=request.args.get('as_of', datetime.date.today().isoformat())
    rows=db.execute("""
        SELECT a.name,a.type,COALESCE(SUM(jl.debit-jl.credit),0) as balance
        FROM accounts a
        JOIN journal_lines jl ON a.id=jl.account_id
        JOIN journal_entries je ON je.id=jl.entry_id
        WHERE je.status='posted' AND je.date<=?
        GROUP BY a.id
    """,(as_of,)).fetchall()
    income=sum(-float(r['balance']) for r in rows if r['type']=='Income')
    expenses=sum(float(r['balance']) for r in rows if r['type']=='Expense')
    net_profit=income-expenses
    assets=[]; liabilities=[]; equity=[]
    for r in rows:
        bal=round(float(r['balance']),2)
        if abs(bal)<=0.01:
            continue
        name=r['name']
        typ=r['type']
        is_party_ledger=name.endswith(' Ledger')
        if typ=='Asset':
            if bal>=0:
                assets.append({'name':name,'amount':bal})
            elif is_party_ledger:
                # A customer ledger in credit is money held on their behalf.
                liabilities.append({'name':'Customer Advance / Credit - '+name.replace(' Ledger',''),'amount':abs(bal)})
            else:
                # Contra assets (Accumulated Depreciation, provisions) stay on the
                # asset side as a negative, they are not liabilities.
                assets.append({'name':name,'amount':bal})
        elif typ=='Liability':
            if bal<=0:
                liabilities.append({'name':name,'amount':abs(bal)})
            elif is_party_ledger:
                assets.append({'name':'Vendor Advance / Debit - '+name.replace(' Ledger',''),'amount':bal})
            else:
                liabilities.append({'name':name,'amount':-bal})
        elif typ=='Equity':
            # Equity is credit-positive. A debit balance (drawings, accumulated
            # loss) must stay negative, otherwise the sheet cannot balance.
            equity.append({'name':name,'amount':round(-bal,2)})
    if abs(net_profit)>0.01:
        equity.append({'name':'Current Profit / Loss','amount':round(net_profit,2)})
    total_assets=sum(r['amount'] for r in assets)
    total_liab=sum(r['amount'] for r in liabilities)
    total_equity=sum(r['amount'] for r in equity)
    db.close()
    return jsonify({'as_of':as_of,'assets':assets,'liabilities':liabilities,'equity':equity,
        'total_assets':round(total_assets,2),'total_liabilities':round(total_liab,2),
        'total_equity':round(total_equity,2),'total_liabilities_equity':round(total_liab+total_equity,2),
        'difference':round(total_assets-(total_liab+total_equity),2)})

@app.route('/api/reports/profit-loss')
def profit_loss():
    db=get_db()
    frm=request.args.get('from',datetime.date.today().replace(day=1).isoformat())
    to =request.args.get('to', datetime.date.today().isoformat())
    income =db.execute("SELECT a.name,COALESCE(SUM(jl.credit-jl.debit),0) as amount FROM accounts a JOIN journal_lines jl ON a.id=jl.account_id JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND a.type='Income' AND je.date BETWEEN ? AND ? GROUP BY a.id HAVING amount<>0",(frm,to)).fetchall()
    cogs_r =db.execute("SELECT COALESCE(SUM(jl.debit-jl.credit),0) as v FROM journal_lines jl JOIN journal_entries je ON jl.entry_id=je.id JOIN accounts a ON jl.account_id=a.id WHERE je.status='posted' AND a.name='Purchase / COGS' AND je.date BETWEEN ? AND ?",(frm,to)).fetchone()
    cogs   =float(cogs_r['v']) if cogs_r else 0
    purchases_r =db.execute("SELECT COALESCE(SUM(sm.qty*sm.rate),0) as v FROM stock_movements sm JOIN journal_entries je ON sm.entry_id=je.id WHERE je.status='posted' AND sm.movement_type='in' AND je.entry_type='purchase' AND sm.date BETWEEN ? AND ?",(frm,to)).fetchone()
    purchases = float(purchases_r['v']) if purchases_r else 0
    stk_val=float(db.execute("SELECT COALESCE(SUM(qty_on_hand*purchase_rate),0) FROM items WHERE is_service=0").fetchone()[0])
    expense=db.execute("SELECT a.name,COALESCE(SUM(jl.debit-jl.credit),0) as amount FROM accounts a JOIN journal_lines jl ON a.id=jl.account_id JOIN journal_entries je ON jl.entry_id=je.id WHERE je.status='posted' AND a.type='Expense' AND a.name NOT IN ('Purchase / COGS','Income Tax Expense') AND je.date BETWEEN ? AND ? GROUP BY a.id HAVING amount<>0",(frm,to)).fetchall()
    ti=sum(float(r['amount']) for r in income)
    te=sum(float(r['amount']) for r in expense)
    gp=ti-cogs
    profit_before_tax=gp-te
    # Income tax that has actually been posted to the ledger in this period.
    income_tax_expense=round(account_period_net(db,'Income Tax Expense',frm,to),2)
    income_tax_adjustment=profit_loss_income_tax_adjustment(db, frm, to, profit_before_tax, ti)
    # net_profit must reconcile with the balance sheet, so it uses posted tax
    # only. The computed provision stays available as an estimate.
    net_profit=round(profit_before_tax-income_tax_expense,2)
    db.close()
    return jsonify({'from':frm,'to':to,'income':[dict(r) for r in income],'cogs':cogs,
        'purchases':purchases,'closing_stock':stk_val,'gross_profit':gp,'expense':[dict(r) for r in expense],
        'total_income':ti,'total_expense':te,'profit_before_tax':profit_before_tax,
        'income_tax_expense':income_tax_expense,
        'estimated_profit_after_tax':income_tax_adjustment['profit_after_tax'],
        'income_tax_adjustment':income_tax_adjustment,'net_profit':net_profit})

@app.route('/api/reports/stock')
def stock_report():
    db=get_db()
    rows=db.execute("SELECT *,qty_on_hand*purchase_rate as stock_value FROM items ORDER BY name").fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/reports/daily-activity')
def daily_activity():
    db=get_db(); date=request.args.get('date',datetime.date.today().isoformat())
    rows=db.execute("SELECT id,date,voucher_no,description,entry_type,total_amount,status FROM journal_entries WHERE date=? AND status='posted' ORDER BY created_at DESC",(date,)).fetchall()
    db.close(); return jsonify([dict(r) for r in rows])

@app.route('/api/reports/aging')
def aging():
    db=get_db()
    today=datetime.date.today()
    parties=db.execute("SELECT name,type,balance FROM parties WHERE balance!=0 ORDER BY ABS(balance) DESC").fetchall()
    result=[]
    for p in parties:
        ptype=p['type']
        balance=float(p['balance'] or 0)
        # Negative balance means the party is in advance, whatever their type is.
        if balance<0:
            result.append({**dict(p),'0_30':0,'31_60':0,'61_90':0,'90_plus':0,'total':abs(balance),'advance':True})
            continue
        # 'both' parties used to match no source type at all, so their buckets
        # always came back empty even though a balance was outstanding.
        source_type='purchase' if ptype=='vendor' else 'sale'
        ledger_account=f"{p['name']} Ledger"
        txns=db.execute("""
            SELECT je.date, je.entry_type,
                   COALESCE(SUM(CASE WHEN jl.account_name=? THEN jl.debit-jl.credit ELSE 0 END),0) AS ledger_net,
                   je.total_amount
            FROM journal_entries je
            JOIN journal_lines jl ON jl.entry_id=je.id
            WHERE je.status='posted' AND je.entry_type=?
              AND (jl.party_name=? OR jl.account_name=?)
            GROUP BY je.id
            ORDER BY je.date DESC, je.id DESC
        """,(ledger_account, source_type, p['name'], ledger_account)).fetchall()
        buckets={'0_30':0,'31_60':0,'61_90':0,'90_plus':0}
        outstanding=abs(balance)
        for t in txns:
            if outstanding<=0:
                break
            # Age the amount actually charged to the party ledger. For a tax
            # invoice that is the net receivable, not the gross invoice total.
            ledger_amt=abs(float(t['ledger_net'] or 0)) or float(t['total_amount'] or 0)
            amt=min(ledger_amt,outstanding)
            if amt<=0:
                continue
            try:
                age=(today-datetime.date.fromisoformat(t['date'])).days
            except (ValueError, TypeError):
                age=0
            key='0_30' if age<=30 else '31_60' if age<=60 else '61_90' if age<=90 else '90_plus'
            buckets[key]+=round(amt,2)
            outstanding-=amt
        if outstanding>0.01:
            # Balance that no open invoice explains (opening balances, adjustments).
            buckets['90_plus']=round(buckets['90_plus']+outstanding,2)
        result.append({**dict(p),**buckets,'total':abs(balance),'advance':False})
    db.close(); return jsonify(result)

@app.route('/api/reports/general-ledger')
def general_ledger_report():
    db=get_db()
    frm=request.args.get('from','0000-01-01')
    to=request.args.get('to','9999-12-31')
    rows=db.execute("""
        SELECT je.date,je.voucher_no,je.description,je.entry_type,jl.account_name,jl.debit,jl.credit,jl.party_name
        FROM journal_lines jl
        JOIN journal_entries je ON je.id=jl.entry_id
        WHERE je.status='posted' AND je.date BETWEEN ? AND ?
        ORDER BY je.date,je.id,jl.id
    """,(frm,to)).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/reports/invoices')
def invoices_report():
    db=get_db()
    frm=request.args.get('from','0000-01-01')
    to=request.args.get('to','9999-12-31')
    rows=db.execute("""
        SELECT je.id,je.date,je.voucher_no,je.reference_no,je.description,je.entry_type,je.total_amount,
               je.tax_data,je.tax_doc_no,je.tax_uuid,je.tax_doc_type,
               COALESCE((SELECT party_name FROM journal_lines WHERE entry_id=je.id AND party_name!='' LIMIT 1),'') party_name
        FROM journal_entries je
        WHERE je.status='posted' AND je.entry_type IN ('sale','purchase') AND je.date BETWEEN ? AND ?
        ORDER BY je.date DESC,je.id DESC
    """,(frm,to)).fetchall()
    db.close()
    return jsonify([dict(r) for r in rows])

@app.route('/api/assets/depreciate',methods=['POST'])
def post_depreciation():
    db=get_db()
    today=request.json.get('date') or datetime.date.today().isoformat()
    try:
        ensure_period_open(db, today)
    except ValueError as e:
        db.close()
        return jsonify({'error':str(e)}),400
    existing=db.execute("""
        SELECT id FROM journal_entries
        WHERE status='posted' AND entry_type='expense' AND description='Monthly Depreciation'
          AND substr(date,1,7)=substr(?,1,7)
        LIMIT 1
    """,(today,)).fetchone()
    if existing:
        db.close()
        return jsonify({'error':'Is month ki depreciation pehle post ho chuki hai.'}),400
    assets=db.execute("SELECT * FROM fixed_assets WHERE book_value>0").fetchall()
    total=0
    lines=[]
    for a in assets:
        rate=float(a['dep_rate'] or 0)
        cost=float(a['cost'] or 0)
        book=float(a['book_value'] or 0)
        method=(a['dep_method'] or 'straight_line').strip().lower()
        # dep_method was stored but never used: everything depreciated on the
        # reducing balance. Straight line must charge on original cost.
        if method in ('reducing_balance','declining_balance','wdv','diminishing'):
            base=book
        else:
            base=cost
        dep=round(base*rate/100/12,2)
        if dep<=0:
            continue
        dep=min(dep,book)   # never depreciate below zero book value
        total+=dep
        lines.append((a['id'],dep))
    if total<=0:
        db.close()
        return jsonify({'error':'Depreciation ke liye koi active asset nahi mila'}),400
    eid=db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no) VALUES(?,?,?,?,?)",
        (today,'Monthly Depreciation','expense',total,next_voucher_no(db,'expense',today))).lastrowid
    dep_id=get_or_create_account(db,'Depreciation Expense','Expense')
    acc_dep_id=get_or_create_account(db,'Accumulated Depreciation','Asset')
    db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,dep_id,'Depreciation Expense',total,0))
    db.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(total,dep_id))
    db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,acc_dep_id,'Accumulated Depreciation',0,total))
    db.execute("UPDATE accounts SET balance=balance-? WHERE id=?",(total,acc_dep_id))
    for aid,dep in lines:
        db.execute("UPDATE fixed_assets SET book_value=book_value-? WHERE id=?",(dep,aid))
    recalc_inventory_costs(db)
    recalc_party_balances(db)
    db.commit(); db.close()
    return jsonify({'ok':True,'entry_id':eid,'amount':round(total,2),'assets':len(lines)})

@app.route('/api/system/health')
def system_health():
    db=get_db()
    totals=db.execute("SELECT COALESCE(SUM(debit),0) dr, COALESCE(SUM(credit),0) cr FROM journal_lines jl JOIN journal_entries je ON je.id=jl.entry_id WHERE je.status='posted'").fetchone()
    stock_value=current_stock_book_value(db)
    stock_gl_val=stock_gl_balance(db)
    cash_accounts=[dict(r) for r in db.execute("SELECT name,balance FROM accounts WHERE type='Asset' AND (cash_bank=1 OR name='Cash in Hand' OR name LIKE 'Bank -%' OR lower(name) LIKE '%bank%') AND balance<0").fetchall()]
    weak_users=seeded_default_users_present(db)
    bs=db.execute("""
        SELECT COALESCE(SUM(CASE WHEN a.type IN ('Asset','Expense') THEN jl.debit-jl.credit ELSE 0 END),0) dr_side,
               COALESCE(SUM(CASE WHEN a.type IN ('Liability','Equity','Income') THEN jl.credit-jl.debit ELSE 0 END),0) cr_side
        FROM journal_lines jl
        JOIN journal_entries je ON je.id=jl.entry_id
        JOIN accounts a ON a.id=jl.account_id
        WHERE je.status='posted'""").fetchone()
    checks=[
        {'name':'Trial Balance','ok':abs(float(totals['dr'])-float(totals['cr']))<0.01,'detail':f"Dr {totals['dr']:.2f} / Cr {totals['cr']:.2f}"},
        {'name':'Balance Sheet balances','ok':abs(float(bs['dr_side'])-float(bs['cr_side']))<0.01,
         'detail':f"Assets+Expenses {float(bs['dr_side']):.2f} / Liab+Equity+Income {float(bs['cr_side']):.2f}"},
        {'name':'Stock GL matches inventory','ok':abs(stock_gl_val-stock_value)<0.01,'detail':f"GL {stock_gl_val:.2f} / Stock {stock_value:.2f}"},
        {'name':'No negative cash/bank','ok':len(cash_accounts)==0,'detail':cash_accounts},
        {'name':'No default passwords','ok':len(weak_users)==0,
         'detail':(f"Change the password for: {', '.join(weak_users)}" if weak_users else 'None')},
    ]
    db.close()
    return jsonify({'ok':all(c['ok'] for c in checks),'checks':checks})

@app.route('/api/system/backup',methods=['POST'])
def backup_db():
    dest=make_backup('backup')
    return jsonify({'ok':True,'path':dest})

@app.route('/api/system/backups')
def list_backups():
    backup_dir=backup_dir_for_tenant(effective_tenant_id())
    os.makedirs(backup_dir,exist_ok=True)
    files=[]
    for name in sorted(os.listdir(backup_dir), reverse=True):
        if name.endswith('.db'):
            path=os.path.join(backup_dir,name)
            files.append({'name':name,'path':path,'size':os.path.getsize(path)})
    return jsonify(files)

@app.route('/api/system/restore-backup',methods=['POST'])
def restore_backup():
    name=(request.json or {}).get('name','')
    tenant_id = effective_tenant_id()
    backup_dir=backup_dir_for_tenant(tenant_id)
    src=os.path.join(backup_dir,os.path.basename(name))
    if not name or not os.path.exists(src):
        return jsonify({'error':'Backup file nahi mili'}),400
    safety=os.path.join(backup_dir,'before-restore-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S')+'.db')
    target = tenant_db_path(tenant_id) if tenant_id else DB
    shutil.copy2(target,safety)
    shutil.copy2(src,target)
    # The restored file is a different database; make sure migrations and the
    # balance catch-up run against it on the next request.
    _MIGRATED_DB_PATHS.discard(target)
    return jsonify({'ok':True,'restored':src,'safety_backup':safety})

@app.route('/api/system/recalculate-inventory',methods=['POST'])
def recalculate_inventory():
    db=get_db()
    recalc_inventory_costs(db)
    recalc_party_balances(db)
    db.commit(); db.close()
    return jsonify({'ok':True})

@app.route('/api/system/repair-all',methods=['POST'])
def repair_all():
    db=get_db()
    safety=make_backup('before-repair')
    merge_duplicate_bank_accounts(db)
    merge_duplicate_stock_items(db)
    recalc_inventory_costs(db)
    stock_reconciliation = reconcile_stock_gl(db)
    recalc_party_balances(db)
    backfill_tax_identity(db)
    db.commit(); db.close()
    return jsonify({'ok':True,'safety_backup':safety,'stock_reconciliation':stock_reconciliation})

@app.route('/api/setup/opening-balances',methods=['GET','POST'])
def opening_balances():
    db=get_db()
    if request.method=='POST':
        payload=request.json or {}
        items=payload.get('balances',[])
        stock_items=payload.get('stock_items',[])
        today=(payload.get('date') or datetime.date.today().isoformat())
        try:
            today=validate_posting_date(db, today)
        except ValueError as e:
            db.close(); return jsonify({'error':str(e)}),400
        if db.execute("SELECT id FROM journal_entries WHERE entry_type='opening' LIMIT 1").fetchone():
            db.close()
            return jsonify({'error':'Opening balances already posted. Pehle reverse/adjustment entry banayein; duplicate opening allowed nahi.'}),400
        if stock_items and any((i.get('account') or '').strip().lower() == 'stock / inventory' and float(i.get('amount',0) or 0) > 0 for i in items):
            db.close()
            return jsonify({'error':'Stock opening ko sirf Stock Items section mein add karein. Stock / Inventory account mein duplicate amount na daalein.'}),400
        stock_total=sum(float(i.get('qty',0) or 0)*float(i.get('rate',0) or 0) for i in stock_items if i.get('name'))
        dr_total=sum(float(i.get('amount',0)) for i in items if i.get('side')=='debit') + stock_total
        cr_total=sum(float(i.get('amount',0)) for i in items if i.get('side')=='credit')
        if dr_total>0 or cr_total>0:
            eid=db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no) VALUES(?,?,?,?,?)",(today,'Opening Balances','opening',max(dr_total,cr_total),next_voucher_no(db,'opening',today))).lastrowid
            for item in items:
                aname=item.get('account',''); amount=float(item.get('amount',0)); side=item.get('side','debit')
                if not aname or amount<=0: continue
                if account_name_suggests_bank(aname):
                    aname = resolve_bank_account_name(db, aname)
                aid=get_or_create_account(db,aname,item.get('type','Asset'))
                dr=amount if side=='debit' else 0; cr=amount if side=='credit' else 0
                db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,aid,aname,dr,cr))
                db.execute("UPDATE accounts SET balance=balance+?-? WHERE id=?",(dr,cr,aid))
                # Also update party balance if it's a party ledger
                if 'Ledger' in aname:
                    pname=aname.replace(' Ledger','')
                    if side=='credit':
                        db.execute("INSERT OR IGNORE INTO parties(name,type) VALUES(?,?)",(pname,'vendor'))
                        db.execute("UPDATE parties SET balance=balance+? WHERE name=?",(amount,pname))
                    else:
                        db.execute("INSERT OR IGNORE INTO parties(name,type) VALUES(?,?)",(pname,'customer'))
                        db.execute("UPDATE parties SET balance=balance+? WHERE name=?",(amount,pname))
            if stock_total > 0:
                stock_acc_id=get_or_create_account(db,'Stock / Inventory','Asset')
                db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",
                    (eid,stock_acc_id,'Stock / Inventory',stock_total,0))
                db.execute("UPDATE accounts SET balance=balance+? WHERE id=?",(stock_total,stock_acc_id))
                for s in stock_items:
                    name=(s.get('name') or '').strip()
                    qty=float(s.get('qty',0) or 0)
                    rate=float(s.get('rate',0) or 0)
                    if not name or qty<=0:
                        continue
                    item=upsert_stock_item(db,name,s.get('unit','units'),rate)
                    db.execute("UPDATE items SET qty_on_hand=qty_on_hand+?, purchase_rate=CASE WHEN ?>0 THEN ? ELSE purchase_rate END WHERE id=?",
                        (qty,rate,rate,item['id']))
                    db.execute("INSERT INTO stock_movements(item_id,item_name,movement_type,qty,rate,party_name,entry_id,date) VALUES(?,?,?,?,?,?,?,?)",
                        (item['id'],item['name'],'in',qty,rate,'Opening Balance',eid,today))
            diff=round(dr_total-cr_total,2)
            if abs(diff)>0.01:
                eq_id=get_or_create_account(db,'Owner Equity','Equity')
                eq_dr = abs(diff) if diff < 0 else 0
                eq_cr = diff if diff > 0 else 0
                db.execute("INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit) VALUES(?,?,?,?,?)",(eid,eq_id,'Owner Equity',eq_dr,eq_cr))
                db.execute("UPDATE accounts SET balance=balance+?-? WHERE id=?",(eq_dr,eq_cr,eq_id))
            if db.execute("SELECT id FROM company LIMIT 1").fetchone():
                db.execute("UPDATE company SET ob_done=1 WHERE 1=1")
        db.commit(); db.close(); return jsonify({'ok':True})
    accs=db.execute("SELECT name,type,balance FROM accounts WHERE is_system=1 ORDER BY type,name").fetchall()
    co=db.execute("SELECT ob_done FROM company LIMIT 1").fetchone()
    has_opening=db.execute("SELECT id FROM journal_entries WHERE entry_type='opening' LIMIT 1").fetchone()
    ob_done=bool((co and co['ob_done']) or has_opening)
    db.close(); return jsonify({'accounts':[dict(a) for a in accs],'ob_done':ob_done})

@app.route('/api/month-end/close',methods=['POST'])
def month_end_close():
    db=get_db(); today=datetime.date.today()
    mo_str=(today.replace(day=1)-datetime.timedelta(days=1)).strftime('%Y-%m')
    lock_date=(today.replace(day=1)-datetime.timedelta(days=1)).isoformat()
    accs=[dict(a) for a in db.execute("SELECT name,type,balance FROM accounts WHERE balance!=0").fetchall()]
    pts =[dict(p) for p in db.execute("SELECT name,type,balance FROM parties WHERE balance!=0").fetchall()]
    stk =[dict(s) for s in db.execute("SELECT name,qty_on_hand,purchase_rate FROM items").fetchall()]
    snap={'month':mo_str,'closed_at':today.isoformat(),'accounts':accs,'parties':pts,'stock':stk}
    db.execute("INSERT INTO journal_entries(date,description,entry_type,total_amount,original_text,voucher_no) VALUES(?,?,?,?,?,?)",
        (today.isoformat(),f'Month-End Closing {mo_str}','closing',0,json.dumps(snap),next_voucher_no(db,'closing',today.isoformat())))
    # Never move an existing lock backwards, that would re-open a closed period.
    current_lock=locked_until(db)
    if not current_lock or lock_date > current_lock:
        db.execute("UPDATE company SET locked_until=? WHERE 1=1",(lock_date,))
    else:
        lock_date=current_lock
    db.commit(); db.close()
    return jsonify({'ok':True,'snapshot':snap,'month':mo_str,'locked_until':lock_date})

@app.route('/api/year-end/close',methods=['POST'])
def year_end_close():
    """Close the books: move every Income and Expense balance into Retained
    Earnings so the new year starts from zero. Without this the balance sheet
    reported lifetime profit as 'current' profit forever."""
    db=get_db()
    try:
        d=request.json or {}
        as_of=(d.get('as_of') or '').strip() or datetime.date.today().isoformat()
        try:
            as_of_date=datetime.date.fromisoformat(as_of)
        except ValueError:
            raise ValueError('as_of date ghalat hai. Format YYYY-MM-DD hona chahiye.')
        if as_of_date > datetime.date.today():
            raise ValueError('Future date par year-end close nahi ho sakta.')
        ensure_period_open(db, as_of)
        if db.execute("""SELECT id FROM journal_entries
                         WHERE entry_type='year_closing' AND status='posted' AND date=? LIMIT 1""",(as_of,)).fetchone():
            raise ValueError(f'{as_of} ki year-end closing pehle ho chuki hai.')

        rows=db.execute("""
            SELECT a.id, a.name, a.type, COALESCE(SUM(jl.debit-jl.credit),0) AS net
            FROM accounts a
            JOIN journal_lines jl ON jl.account_id=a.id
            JOIN journal_entries je ON je.id=jl.entry_id
            WHERE je.status='posted' AND je.date<=? AND a.type IN ('Income','Expense')
            GROUP BY a.id
            HAVING ABS(net) > 0.005
        """,(as_of,)).fetchall()
        if not rows:
            raise ValueError('Close karne ke liye koi income/expense balance nahi mila.')

        # Income sits credit-side (net<0), expense debit-side (net>0).
        net_total=round(sum(float(r['net'] or 0) for r in rows),2)   # >0 means loss
        profit=round(-net_total,2)
        year_label=as_of_date.year
        eid=db.execute("""INSERT INTO journal_entries(date,description,entry_type,total_amount,voucher_no,original_text)
                          VALUES(?,?,?,?,?,?)""",
            (as_of,f'Year-End Closing {year_label}','year_closing',abs(profit),
             next_voucher_no(db,'closing',as_of),
             json.dumps({'as_of':as_of,'profit':profit,'accounts':[dict(r) for r in rows]}))).lastrowid

        for r in rows:
            net=round(float(r['net'] or 0),2)
            # Post the exact opposite so the account ends at zero.
            dr=abs(net) if net<0 else 0
            cr=net if net>0 else 0
            db.execute("""INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name)
                          VALUES(?,?,?,?,?,?)""",(eid,r['id'],r['name'],dr,cr,''))
            db.execute("UPDATE accounts SET balance=balance+?-? WHERE id=?",(dr,cr,r['id']))

        re_id=get_or_create_account(db,'Retained Earnings','Equity')
        re_dr=abs(profit) if profit<0 else 0     # loss reduces retained earnings
        re_cr=profit if profit>0 else 0
        db.execute("""INSERT INTO journal_lines(entry_id,account_id,account_name,debit,credit,party_name)
                      VALUES(?,?,?,?,?,?)""",(eid,re_id,'Retained Earnings',re_dr,re_cr,''))
        db.execute("UPDATE accounts SET balance=balance+?-? WHERE id=?",(re_dr,re_cr,re_id))

        db.execute("UPDATE company SET locked_until=? WHERE 1=1",(as_of,))
        db.commit()
        return jsonify({'ok':True,'entry_id':eid,'as_of':as_of,'profit_transferred':profit,
                        'accounts_closed':len(rows),'locked_until':as_of})
    except ValueError as e:
        db.rollback(); return jsonify({'error':str(e)}),400
    except Exception as e:
        db.rollback(); return jsonify({'error':str(e)}),500
    finally:
        db.close()

@app.route('/api/month-end/snapshot')
def get_snapshot():
    db=get_db()
    row=db.execute("SELECT original_text,date FROM journal_entries WHERE entry_type='closing' ORDER BY date DESC LIMIT 1").fetchone()
    db.close()
    if not row: return jsonify(None)
    try: snap=json.loads(row['original_text']); snap['date']=row['date']; return jsonify(snap)
    except: return jsonify(None)

@app.route('/api/company/switch-type',methods=['POST'])
def switch_type():
    db=get_db()
    db.execute("UPDATE company SET business_types=? WHERE 1=1",(json.dumps(request.json.get('business_types',[])),))
    db.commit(); db.close(); return jsonify({'ok':True})


# ─── UNDO LAST ENTRY ───
@app.route('/api/entries/undo-last', methods=['POST'])
def undo_last():
    db = get_db()
    try:
        # Get last posted entry
        last = db.execute("""
            SELECT id FROM journal_entries
            WHERE entry_type NOT IN ('opening','closing','reversal')
              AND status='posted'
              AND id NOT IN (
                  SELECT reversed_entry_id FROM journal_entries
                  WHERE reversed_entry_id IS NOT NULL AND status='posted'
              )
            ORDER BY id DESC LIMIT 1
        """).fetchone()
        if not last:
            db.close()
            return jsonify({'error': 'Koi entry nahi mili jo undo ho sake'}), 400

        eid = last['id']
        entry = db.execute("SELECT * FROM journal_entries WHERE id=?", (eid,)).fetchone()
        rev_id=reverse_entry(db,eid)
        recalc_inventory_costs(db)
        recalc_party_balances(db)

        db.commit()
        db.close()
        return jsonify({'ok': True, 'undone': dict(entry), 'reversal_id': rev_id})
    except Exception as e:
        db.rollback()
        db.close()
        return jsonify({'error': str(e)}), 500


# ─── FULL RESET ───
@app.route('/api/reset-all', methods=['POST'])
def reset_all():
    db = get_db()
    try:
        safety=make_backup('before-reset')
        # Disable FK checks temporarily for clean reset
        db.execute("PRAGMA foreign_keys = OFF")
        # Delete child tables first
        db.execute("DELETE FROM ai_conversations")
        db.execute("DELETE FROM cpr_challans")
        db.execute("DELETE FROM production_orders")
        db.execute("DELETE FROM bom_lines")
        db.execute("DELETE FROM bom")
        db.execute("DELETE FROM recipes")
        db.execute("DELETE FROM stock_movements")
        db.execute("DELETE FROM journal_lines")
        db.execute("DELETE FROM journal_entries")
        db.execute("DELETE FROM fixed_assets")
        db.execute("DELETE FROM employees")
        db.execute("DELETE FROM parties")
        db.execute("DELETE FROM items")
        db.execute("DELETE FROM company")
        # Reset account balances, remove auto-created accounts
        db.execute("UPDATE accounts SET balance=0")
        db.execute("DELETE FROM accounts WHERE is_system=0 OR is_system IS NULL")
        db.execute("PRAGMA foreign_keys = ON")
        db.commit()
        db.close()
        return jsonify({'ok': True,'safety_backup':safety})
    except Exception as e:
        db.rollback()
        db.close()
        return jsonify({'error': str(e)}), 500

if __name__=='__main__':
    init_db()
    port = int(os.environ.get('PORT', '5000'))
    print(f"\n✓ Datanura AI Accounting — http://0.0.0.0:{port}\n")
    app.run(debug=False,port=port,host='0.0.0.0')
