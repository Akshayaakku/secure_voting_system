
from flask import Flask, request, jsonify, session
from flask_cors import CORS
from functools import wraps
import jwt
import datetime
import bcrypt
import sqlite3
import re
import html
import uuid
import hashlib
import base64
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import json
import time
from collections import defaultdict

app = Flask(__name__)
app.config['SECRET_KEY'] = Fernet.generate_key()
CORS(app, supports_credentials=True)

# Rate limiting storage
rate_limit_store = defaultdict(list)

# Generate encryption key for sensitive data
kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=b'secure_voting_salt_2024',
    iterations=480000,
)
key = base64.urlsafe_b64encode(kdf.derive(app.config['SECRET_KEY']))
cipher_suite = Fernet(key)

# Database initialization
def init_db():
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    # Users table with role-based access
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            role TEXT DEFAULT 'voter' CHECK(role IN ('voter', 'admin')),
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )
    ''')

    # Elections table
    c.execute('''
        CREATE TABLE IF NOT EXISTS elections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            start_date TIMESTAMP NOT NULL,
            end_date TIMESTAMP NOT NULL,
            is_active INTEGER DEFAULT 1,
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (created_by) REFERENCES users(id)
        )
    ''')

    # Candidates table
    c.execute('''
        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            election_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT,
            vote_count INTEGER DEFAULT 0,
            FOREIGN KEY (election_id) REFERENCES elections(id)
        )
    ''')

    # Votes table (encrypted voter identity)
    c.execute('''
        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            election_id INTEGER NOT NULL,
            candidate_id INTEGER NOT NULL,
            voter_hash TEXT NOT NULL,
            encrypted_voter_id TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY (election_id) REFERENCES elections(id),
            FOREIGN KEY (candidate_id) REFERENCES candidates(id),
            UNIQUE(election_id, voter_hash)
        )
    ''')

    # Audit log table
    c.execute('''
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            user_id INTEGER,
            details TEXT,
            ip_address TEXT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')

    # Create default admin if not exists
    admin_hash = bcrypt.hashpw(b'admin123', bcrypt.gensalt(rounds=12))
    try:
        c.execute('''
            INSERT OR IGNORE INTO users (username, password_hash, email, role)
            VALUES (?, ?, ?, ?)
        ''', ('admin', admin_hash, 'admin@system.local', 'admin'))
    except:
        pass

    conn.commit()
    conn.close()

init_db()

# Security Utilities
def sanitize_input(data):
    """Prevent XSS by escaping HTML"""
    if isinstance(data, str):
        return html.escape(data.strip())
    return data

def validate_email(email):
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

def validate_username(username):
    pattern = r'^[a-zA-Z0-9_]{3,30}$'
    return re.match(pattern, username) is not None

def encrypt_sensitive_data(data):
    return cipher_suite.encrypt(data.encode()).decode()

def decrypt_sensitive_data(encrypted_data):
    return cipher_suite.decrypt(encrypted_data.encode()).decode()

def rate_limit(key, max_requests=5, window=60):
    now = time.time()
    rate_limit_store[key] = [t for t in rate_limit_store[key] if now - t < window]
    if len(rate_limit_store[key]) >= max_requests:
        return False
    rate_limit_store[key].append(now)
    return True

def log_audit(action, user_id=None, details=None):
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    ip = request.remote_addr
    c.execute('''
        INSERT INTO audit_log (action, user_id, details, ip_address)
        VALUES (?, ?, ?, ?)
    ''', (action, user_id, json.dumps(details) if details else None, ip))
    conn.commit()
    conn.close()

# Decorators
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            auth_header = request.headers['Authorization']
            try:
                token = auth_header.split(" ")[1]
            except IndexError:
                return jsonify({'message': 'Token malformed'}), 401

        if not token:
            return jsonify({'message': 'Token is missing'}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            conn = sqlite3.connect('voting.db')
            c = conn.cursor()
            c.execute('SELECT * FROM users WHERE id = ? AND is_active = 1', (data['user_id'],))
            current_user = c.fetchone()
            conn.close()

            if not current_user:
                return jsonify({'message': 'User not found or inactive'}), 401

            request.current_user = {
                'id': current_user[0],
                'username': current_user[1],
                'role': current_user[4]
            }
        except jwt.ExpiredSignatureError:
            return jsonify({'message': 'Token has expired'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'message': 'Token is invalid'}), 401

        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not hasattr(request, 'current_user') or request.current_user['role'] != 'admin':
            log_audit('UNAUTHORIZED_ADMIN_ACCESS', request.current_user.get('id'))
            return jsonify({'message': 'Admin privileges required'}), 403
        return f(*args, **kwargs)
    return decorated

# Routes
@app.route('/api/register', methods=['POST'])
def register():
    data = request.get_json()

    # Input validation
    username = sanitize_input(data.get('username', ''))
    password = data.get('password', '')
    email = sanitize_input(data.get('email', ''))

    if not username or not password or not email:
        return jsonify({'message': 'All fields are required'}), 400

    if not validate_username(username):
        return jsonify({'message': 'Username must be 3-30 characters, alphanumeric and underscores only'}), 400

    if not validate_email(email):
        return jsonify({'message': 'Invalid email format'}), 400

    if len(password) < 8:
        return jsonify({'message': 'Password must be at least 8 characters'}), 400

    # Rate limiting
    client_ip = request.remote_addr
    if not rate_limit(f"register_{client_ip}", max_requests=3, window=300):
        return jsonify({'message': 'Too many registration attempts. Please try again later.'}), 429

    password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))

    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    try:
        c.execute('''
            INSERT INTO users (username, password_hash, email)
            VALUES (?, ?, ?)
        ''', (username, password_hash, email))
        conn.commit()
        user_id = c.lastrowid
        log_audit('USER_REGISTERED', user_id, {'username': username})
        conn.close()
        return jsonify({'message': 'User registered successfully'}), 201
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'message': 'Username or email already exists'}), 409

@app.route('/api/login', methods=['POST'])
def login():
    data = request.get_json()
    username = sanitize_input(data.get('username', ''))
    password = data.get('password', '')

    if not username or not password:
        return jsonify({'message': 'Username and password required'}), 400

    # Rate limiting
    client_ip = request.remote_addr
    if not rate_limit(f"login_{client_ip}", max_requests=5, window=60):
        return jsonify({'message': 'Too many login attempts. Please try again later.'}), 429

    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    c.execute('SELECT * FROM users WHERE username = ? AND is_active = 1', (username,))
    user = c.fetchone()
    conn.close()

    if not user or not bcrypt.checkpw(password.encode('utf-8'), user[2]):
        log_audit('FAILED_LOGIN', None, {'username': username, 'ip': client_ip})
        return jsonify({'message': 'Invalid credentials'}), 401

    # Update last login
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    c.execute('UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?', (user[0],))
    conn.commit()
    conn.close()

    token = jwt.encode({
        'user_id': user[0],
        'username': user[1],
        'role': user[4],
        'exp': datetime.datetime.utcnow() + datetime.timedelta(hours=24),
        'iat': datetime.datetime.utcnow(),
        'jti': str(uuid.uuid4())
    }, app.config['SECRET_KEY'], algorithm="HS256")

    log_audit('USER_LOGIN', user[0], {'username': username})

    return jsonify({
        'token': token,
        'user': {
            'id': user[0],
            'username': user[1],
            'email': user[3],
            'role': user[4]
        }
    })

@app.route('/api/elections', methods=['GET'])
@token_required
def get_elections():
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    c.execute('''
        SELECT e.*, u.username as creator_name,
        CASE 
            WHEN datetime('now') BETWEEN e.start_date AND e.end_date THEN 'active'
            WHEN datetime('now') < e.start_date THEN 'upcoming'
            ELSE 'closed'
        END as status
        FROM elections e
        LEFT JOIN users u ON e.created_by = u.id
        WHERE e.is_active = 1
        ORDER BY e.created_at DESC
    ''')
    elections = c.fetchall()
    conn.close()

    result = []
    for e in elections:
        result.append({
            'id': e[0],
            'title': e[1],
            'description': e[2],
            'start_date': e[3],
            'end_date': e[4],
            'is_active': e[5],
            'created_by': e[6],
            'created_at': e[7],
            'creator_name': e[8],
            'status': e[9]
        })

    return jsonify(result)

@app.route('/api/elections', methods=['POST'])
@token_required
@admin_required
def create_election():
    data = request.get_json()
    title = sanitize_input(data.get('title', ''))
    description = sanitize_input(data.get('description', ''))
    start_date = data.get('start_date')
    end_date = data.get('end_date')
    candidates = data.get('candidates', [])

    if not title or not start_date or not end_date:
        return jsonify({'message': 'Title, start date, and end date are required'}), 400

    if len(candidates) < 2:
        return jsonify({'message': 'At least 2 candidates required'}), 400

    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    try:
        c.execute('''
            INSERT INTO elections (title, description, start_date, end_date, created_by)
            VALUES (?, ?, ?, ?, ?)
        ''', (title, description, start_date, end_date, request.current_user['id']))

        election_id = c.lastrowid

        for candidate in candidates:
            name = sanitize_input(candidate.get('name', ''))
            desc = sanitize_input(candidate.get('description', ''))
            if name:
                c.execute('''
                    INSERT INTO candidates (election_id, name, description)
                    VALUES (?, ?, ?)
                ''', (election_id, name, desc))

        conn.commit()
        log_audit('ELECTION_CREATED', request.current_user['id'], {'election_id': election_id, 'title': title})
        conn.close()
        return jsonify({'message': 'Election created', 'id': election_id}), 201
    except Exception as e:
        conn.close()
        return jsonify({'message': 'Error creating election'}), 500

@app.route('/api/elections/<int:election_id>/candidates', methods=['GET'])
@token_required
def get_candidates(election_id):
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    # Verify election exists and is active
    c.execute('SELECT * FROM elections WHERE id = ? AND is_active = 1', (election_id,))
    election = c.fetchone()
    if not election:
        conn.close()
        return jsonify({'message': 'Election not found'}), 404

    c.execute('''
        SELECT c.*, 
        (SELECT COUNT(*) FROM votes WHERE candidate_id = c.id) as vote_count
        FROM candidates c
        WHERE c.election_id = ?
    ''', (election_id,))
    candidates = c.fetchall()
    conn.close()

    result = []
    for cand in candidates:
        result.append({
            'id': cand[0],
            'election_id': cand[1],
            'name': cand[2],
            'description': cand[3],
            'vote_count': cand[4]
        })

    return jsonify(result)

@app.route('/api/elections/<int:election_id>/vote', methods=['POST'])
@token_required
def cast_vote(election_id):
    data = request.get_json()
    candidate_id = data.get('candidate_id')

    if not candidate_id:
        return jsonify({'message': 'Candidate ID required'}), 400

    # Rate limiting
    client_ip = request.remote_addr
    user_id = request.current_user['id']
    if not rate_limit(f"vote_{user_id}", max_requests=1, window=5):
        return jsonify({'message': 'Please wait before voting again'}), 429

    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    # Check election is active and within time window
    c.execute('''
        SELECT * FROM elections 
        WHERE id = ? AND is_active = 1 
        AND datetime('now') BETWEEN start_date AND end_date
    ''', (election_id,))
    election = c.fetchone()

    if not election:
        conn.close()
        return jsonify({'message': 'Election is not active or has ended'}), 400

    # Verify candidate belongs to election
    c.execute('SELECT * FROM candidates WHERE id = ? AND election_id = ?', (candidate_id, election_id))
    candidate = c.fetchone()
    if not candidate:
        conn.close()
        return jsonify({'message': 'Invalid candidate'}), 400

    # Check if user already voted (using hash of user_id + election_id for anonymity)
    voter_identifier = f"{user_id}:{election_id}"
    voter_hash = hashlib.sha256(voter_identifier.encode()).hexdigest()
    encrypted_voter = encrypt_sensitive_data(str(user_id))

    c.execute('SELECT * FROM votes WHERE election_id = ? AND voter_hash = ?', (election_id, voter_hash))
    if c.fetchone():
        conn.close()
        return jsonify({'message': 'You have already voted in this election'}), 409

    try:
        c.execute('''
            INSERT INTO votes (election_id, candidate_id, voter_hash, encrypted_voter_id, ip_address)
            VALUES (?, ?, ?, ?, ?)
        ''', (election_id, candidate_id, voter_hash, encrypted_voter, client_ip))

        conn.commit()
        log_audit('VOTE_CAST', user_id, {
            'election_id': election_id,
            'candidate_id': candidate_id,
            'voter_hash': voter_hash
        })
        conn.close()
        return jsonify({'message': 'Vote cast successfully'}), 201
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'message': 'You have already voted'}), 409

@app.route('/api/elections/<int:election_id>/results', methods=['GET'])
@token_required
def get_results(election_id):
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    c.execute('SELECT * FROM elections WHERE id = ? AND is_active = 1', (election_id,))
    election = c.fetchone()
    if not election:
        conn.close()
        return jsonify({'message': 'Election not found'}), 404

    # Only show results if election has ended or user is admin
    now = datetime.datetime.now()
    end_date = datetime.datetime.strptime(election[4], '%Y-%m-%d %H:%M:%S') if election[4] else now

    if now < end_date and request.current_user['role'] != 'admin':
        conn.close()
        return jsonify({'message': 'Results not available until election ends'}), 403

    c.execute('''
        SELECT c.id, c.name, c.description, COUNT(v.id) as votes
        FROM candidates c
        LEFT JOIN votes v ON c.id = v.candidate_id
        WHERE c.election_id = ?
        GROUP BY c.id
        ORDER BY votes DESC
    ''', (election_id,))
    results = c.fetchall()

    c.execute('SELECT COUNT(*) FROM votes WHERE election_id = ?', (election_id,))
    total_votes = c.fetchone()[0]

    conn.close()

    return jsonify({
        'election_id': election_id,
        'total_votes': total_votes,
        'candidates': [{
            'id': r[0],
            'name': r[1],
            'description': r[2],
            'votes': r[3],
            'percentage': round((r[3] / total_votes * 100), 2) if total_votes > 0 else 0
        } for r in results]
    })

@app.route('/api/audit-log', methods=['GET'])
@token_required
@admin_required
def get_audit_log():
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()
    c.execute('''
        SELECT a.*, u.username 
        FROM audit_log a
        LEFT JOIN users u ON a.user_id = u.id
        ORDER BY a.timestamp DESC
        LIMIT 100
    ''')
    logs = c.fetchall()
    conn.close()

    return jsonify([{
        'id': l[0],
        'action': l[1],
        'user_id': l[2],
        'username': l[5],
        'details': json.loads(l[3]) if l[3] else None,
        'ip_address': l[4],
        'timestamp': l[5] if len(l) > 5 else None
    } for l in logs])

@app.route('/api/user/votes', methods=['GET'])
@token_required
def get_user_votes():
    user_id = request.current_user['id']
    conn = sqlite3.connect('voting.db')
    c = conn.cursor()

    c.execute('''
        SELECT v.election_id, e.title, v.timestamp
        FROM votes v
        JOIN elections e ON v.election_id = e.id
        WHERE v.encrypted_voter_id = ?
    ''', (encrypt_sensitive_data(str(user_id)),))
    votes = c.fetchall()
    conn.close()

    return jsonify([{
        'election_id': v[0],
        'election_title': v[1],
        'voted_at': v[2]
    } for v in votes])

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)