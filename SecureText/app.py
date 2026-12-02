from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3
import os
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# Use an environment variable for the secret key when deploying.
# The fallback is only for local classroom/demo use.
app.secret_key = os.environ.get(
    "SECRET_KEY",
    "securetext-local-development-key-change-before-deployment"
)

DATABASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "database.db")


# ==============================
# Database Connection
# ==============================

def get_db_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


# ==============================
# Create Database
# ==============================

def init_db():

    conn = get_db_connection()

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE IF NOT EXISTS operations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            operation TEXT NOT NULL,
            original_text TEXT NOT NULL,
            key INTEGER NOT NULL,
            result TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    columns = conn.execute(
        "PRAGMA table_info(operations)"
    ).fetchall()

    column_names = [column["name"] for column in columns]

    if "user_id" not in column_names:
        conn.execute("""
            ALTER TABLE operations
            ADD COLUMN user_id INTEGER
        """)

    conn.commit()
    conn.close()


# ==============================
# Login Required
# ==============================

def login_required(f):

    @wraps(f)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            return redirect(url_for("login"))

        return f(*args, **kwargs)

    return decorated_function


# ==============================
# Caesar Cipher Algorithm
# ==============================

def caesar_cipher(text, key, mode="encrypt"):

    if mode == "decrypt":
        key = -key

    result = ""

    for char in text:

        if char.isupper():

            new_char = chr(
                (ord(char) - 65 + key) % 26 + 65
            )

            result += new_char

        elif char.islower():

            new_char = chr(
                (ord(char) - 97 + key) % 26 + 97
            )

            result += new_char

        else:
            result += char

    return result


# ==============================
# Save Operation
# ==============================

def save_operation(operation, original_text, key, result):

    conn = get_db_connection()

    conn.execute("""
        INSERT INTO operations
        (operation, original_text, key, result, user_id)
        VALUES (?, ?, ?, ?, ?)
    """, (
        operation,
        original_text,
        key,
        result,
        session["user_id"]
    ))

    conn.commit()
    conn.close()


# ==============================
# Home Page
# ==============================

@app.route('/')
def home():

    return render_template('index.html')


# ==============================
# Dashboard
# ==============================

@app.route('/dashboard')
@login_required
def dashboard():

    conn = get_db_connection()

    user_id = session["user_id"]

    total_operations = conn.execute("""
        SELECT COUNT(*) AS total
        FROM operations
        WHERE user_id = ?
    """, (user_id,)).fetchone()["total"]

    encryption_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM operations
        WHERE user_id = ?
        AND operation = 'Encryption'
    """, (user_id,)).fetchone()["total"]

    decryption_count = conn.execute("""
        SELECT COUNT(*) AS total
        FROM operations
        WHERE user_id = ?
        AND operation = 'Decryption'
    """, (user_id,)).fetchone()["total"]

    recent_operations = conn.execute("""
        SELECT *
        FROM operations
        WHERE user_id = ?
        ORDER BY id DESC
        LIMIT 5
    """, (user_id,)).fetchall()

    conn.close()

    return render_template(
        'dashboard.html',
        total_operations=total_operations,
        encryption_count=encryption_count,
        decryption_count=decryption_count,
        recent_operations=recent_operations
    )


# ==============================
# Encryption Page
# ==============================

@app.route('/encrypt', methods=['GET', 'POST'])
@login_required
def encrypt():

    result = None
    original_text = ""
    key = 3

    if request.method == 'POST':

        original_text = request.form.get('text', '')

        try:

            key = int(request.form.get('key', 3))

            if not 1 <= key <= 25:
                raise ValueError

            result = caesar_cipher(
                original_text,
                key,
                "encrypt"
            )

            save_operation(
                "Encryption",
                original_text,
                key,
                result
            )

        except ValueError:

            result = "Invalid Key! Choose a number between 1 and 25."

    return render_template(
        'encrypt.html',
        result=result,
        original_text=original_text,
        key=key
    )


# ==============================
# Decryption Page
# ==============================

@app.route('/decrypt', methods=['GET', 'POST'])
@login_required
def decrypt():

    result = None
    original_text = ""
    key = 3

    if request.method == 'POST':

        original_text = request.form.get('text', '')

        try:

            key = int(request.form.get('key', 3))

            if not 1 <= key <= 25:
                raise ValueError

            result = caesar_cipher(
                original_text,
                key,
                "decrypt"
            )

            save_operation(
                "Decryption",
                original_text,
                key,
                result
            )

        except ValueError:

            result = "Invalid Key! Choose a number between 1 and 25."

    return render_template(
        'decrypt.html',
        result=result,
        original_text=original_text,
        key=key
    )


# ==============================
# History Page
# ==============================

@app.route('/history')
@login_required
def history():

    conn = get_db_connection()

    operations = conn.execute("""
        SELECT *
        FROM operations
        WHERE user_id = ?
        ORDER BY id DESC
    """, (session["user_id"],)).fetchall()

    conn.close()

    return render_template(
        'history.html',
        history=operations
    )


# ==============================
# Delete Single Operation
# ==============================

@app.route('/delete/<int:operation_id>', methods=['POST'])
@login_required
def delete_operation(operation_id):

    conn = get_db_connection()

    conn.execute("""
        DELETE FROM operations
        WHERE id = ? AND user_id = ?
    """, (
        operation_id,
        session["user_id"]
    ))

    conn.commit()
    conn.close()

    return redirect(url_for('history'))


# ==============================
# Clear All History
# ==============================

@app.route('/clear-history', methods=['POST'])
@login_required
def clear_history():

    conn = get_db_connection()

    conn.execute("""
        DELETE FROM operations
        WHERE user_id = ?
    """, (session["user_id"],))

    conn.commit()
    conn.close()

    return redirect(url_for('history'))


# ==============================
# About Page
# ==============================

@app.route('/about')
def about():

    return render_template('about.html')


# ==============================
# Register Page
# ==============================

@app.route('/register', methods=['GET', 'POST'])
def register():

    if request.method == 'POST':

        username = request.form.get(
            'username', ''
        ).strip()

        email = request.form.get(
            'email', ''
        ).strip()

        password = request.form.get(
            'password', ''
        )

        confirm_password = request.form.get(
            'confirm_password', ''
        )

        if not username or not email or not password:

            return render_template(
                'register.html',
                error="Please fill in all fields."
            )

        if password != confirm_password:

            return render_template(
                'register.html',
                error="Passwords do not match."
            )

        if len(password) < 8:

            return render_template(
                'register.html',
                error="Password must be at least 8 characters."
            )

        hashed_password = generate_password_hash(password)

        conn = get_db_connection()

        try:

            conn.execute("""
                INSERT INTO users
                (username, email, password)
                VALUES (?, ?, ?)
            """, (
                username,
                email,
                hashed_password
            ))

            conn.commit()
            conn.close()

            return render_template(
                'login.html',
                success="Account created successfully! Please log in."
            )

        except sqlite3.IntegrityError:

            conn.close()

            return render_template(
                'register.html',
                error="This email is already registered."
            )

    return render_template('register.html')


# ==============================
# Login Page
# ==============================

@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'POST':

        email = request.form.get(
            'email', ''
        ).strip()

        password = request.form.get(
            'password', ''
        )

        conn = get_db_connection()

        user = conn.execute("""
            SELECT *
            FROM users
            WHERE email = ?
        """, (email,)).fetchone()

        conn.close()

        if user and check_password_hash(
            user['password'],
            password
        ):

            session.clear()

            session['user_id'] = user['id']
            session['username'] = user['username']

            return redirect(url_for('home'))

        return render_template(
            'login.html',
            error="Invalid email or password."
        )

    return render_template('login.html')


# ==============================
# Logout
# ==============================

@app.route('/logout')
def logout():

    session.clear()

    return redirect(url_for('home'))


# ==============================
# Run Application
# ==============================

if __name__ == '__main__':

    init_db()

    app.run(debug=True)