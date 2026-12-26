# Loyiha-tokenli-yozuvlar-API-si-oddiy-frontend
Mavzu sifatida **Vazifalar (To-Do) menejeri** tanlandi. Quyida barcha 6 ta talabga javob beruvchi to'liq loyiha tuzilmasi va kodi keltirilgan.

### Loyiha tuzilmasi

```text
todo_project/
├── app.py              # Flask backend API
├── index.html          # Oddiy HTML/JS frontend
├── test_app.py         # Pytest/Unittest testlari
└── requirements.txt    # Kerakli kutubxonalar

```

---

### 1. Kerakli kutubxonalar (`requirements.txt`)

```text
Flask==3.0.3
Flask-JWT-Extended==4.6.0
Flask-CORS==4.0.1
Werkzeug==3.0.3
pytest==8.3.2

```

O'rnatish:

```bash
pip install -r requirements.txt

```

---

### 2. Backend API (`app.py`)

Ma'lumotlar bazasi sifatida tezkor va qo'shimcha sozlash talab qilmaydigan `sqlite3` ishlatilgan. Dastur ishga tushganda avtomatik ravishda `admin` foydalanuvchisi yaratiladi (`admin` / `admin123`).

```python
import sqlite3
from functools import wraps
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required,
    get_jwt_identity, get_jwt
)
from flask_cors import CORS

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = "juda-maxfiy-kalit-soz-2026"
app.config["DATABASE"] = "tasks.db"

# 4) CORS: faqat frontend manzili va Authorization sarlavhasi ruxsat etilgan
CORS(
    app,
    resources={r"/api/*": {"origins": ["http://127.0.0.1:5500", "http://localhost:5500"]}},
    allow_headers=["Content-Type", "Authorization"],
    methods=["GET", "POST", "DELETE", "OPTIONS"]
)

jwt = JWTManager(app)


# --- Ma'lumotlar bazasi yordamchilari ---
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user'
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            );
        """)
        # Standart admin yaratish
        admin = db.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
        if not admin:
            db.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                ("admin", generate_password_hash("admin123"), "admin")
            )
        db.commit()


# 3) admin_required dekoratori
def admin_required():
    def wrapper(fn):
        @wraps(fn)
        @jwt_required()
        def decorator(*args, **kwargs):
            claims = get_jwt()
            if claims.get("role") != "admin":
                return jsonify({"msg": "Faqat adminlar uchun ruxsat etilgan"}), 403
            return fn(*args, **kwargs)
        return decorator
    return wrapper


# --- 1) Autentifikatsiya route'lari ---
@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return jsonify({"msg": "Username va parol kiritilishi shart"}), 400

    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), "user")
        )
        db.commit()
    except sqlite3.IntegrityError:
        return jsonify({"msg": "Bu username band"}), 409

    return jsonify({"msg": "Ro'yxatdan o'tish muvaffaqiyatli"}), 201


@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    db = get_db()
    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        return jsonify({"msg": "Login yoki parol noto'g'ri"}), 401

    # Token ichiga role claim'ini qo'shamiz
    access_token = create_access_token(
        identity=str(user["id"]),
        additional_claims={"role": user["role"], "username": user["username"]}
    )
    return jsonify({"access_token": access_token, "role": user["role"]}), 200


# --- 2) Vazifalar (yozuvlar) route'lari ---
@app.route("/api/tasks", methods=["GET"])
@jwt_required()
def get_tasks():
    user_id = int(get_jwt_identity())
    claims = get_jwt()
    db = get_db()

    # Admin barcha yozuvlarni ko'radi, oddiy foydalanuvchi faqat o'zinikini
    if claims.get("role") == "admin":
        rows = db.execute("""
            SELECT tasks.id, tasks.title, tasks.user_id, users.username
            FROM tasks JOIN users ON tasks.user_id = users.id
        """).fetchall()
    else:
        rows = db.execute(
            "SELECT id, title, user_id FROM tasks WHERE user_id = ?",
            (user_id,)
        ).fetchall()

    return jsonify([dict(row) for row in rows]), 200


@app.route("/api/tasks", methods=["POST"])
@jwt_required()
def create_task():
    user_id = int(get_jwt_identity())
    data = request.get_json() or {}
    title = data.get("title", "").strip()

    if not title:
        return jsonify({"msg": "Vazifa matni bo'sh bo'lmasligi kerak"}), 400

    db = get_db()
    cursor = db.execute(
        "INSERT INTO tasks (title, user_id) VALUES (?, ?)",
        (title, user_id)
    )
    db.commit()
    return jsonify({"id": cursor.lastrowid, "title": title, "user_id": user_id}), 201


@app.route("/api/tasks/<int:task_id>", methods=["DELETE"])
@jwt_required()
def delete_task(task_id):
    user_id = int(get_jwt_identity())
    claims = get_jwt()
    db = get_db()

    task = db.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    if not task:
        return jsonify({"msg": "Yozuv topilmadi"}), 404

    # Boshqaning yozuvini o'chirishga urinish -> 403 (Admin bundan mustasno)
    if task["user_id"] != user_id and claims.get("role") != "admin":
        return jsonify({"msg": "Boshqa foydalanuvchi yozuvini o'chirish taqiqlangan"}), 403

    db.execute("DELETE FROM tasks WHERE id = ?", (task_id,))
    db.commit()
    return jsonify({"msg": "Yozuv o'chirildi"}), 200


# --- 3) Faqat admin ko'radigan foydalanuvchilar ro'yxati ---
@app.route("/api/users", methods=["GET"])
@admin_required()
def list_users():
    db = get_db()
    users = db.execute("SELECT id, username, role FROM users").fetchall()
    return jsonify([dict(u) for u in users]), 200


if __name__ == "__main__":
    init_db()
    app.run(port=5000, debug=True)

```

---

### 3. Frontend (`index.html`)

Ushbu faylni VS Code **Live Server** (`[http://127.0.0.1:5500](http://127.0.0.1:5500)`) yoki `python -m http.server 5500` orqali ochish kerak (CORS sozlamasiga mos kelishi uchun).

```html
<!DOCTYPE html>
<html lang="uz">
<head>
    <meta charset="UTF-8">
    <title>Vazifalar Menejer (JWT)</title>
    <style>
        body { font-family: sans-serif; max-width: 500px; margin: 40px auto; padding: 0 15px; }
        .box { border: 1px solid #ccc; padding: 15px; border-radius: 6px; margin-bottom: 20px; }
        input { padding: 8px; margin: 5px 0; width: 70%; }
        button { padding: 8px 12px; cursor: pointer; }
        ul { list-style: none; padding: 0; }
        li { display: flex; justify-content: space-between; padding: 8px; border-bottom: 1px solid #eee; }
        .hidden { display: none; }
        .error { color: red; }
    </style>
</head>
<body>

    <h2>Vazifalar Tizimi</h2>
    <p id="status" class="error"></p>

    <!-- Login va Registratsiya bo'limi -->
    <div id="auth-section" class="box">
        <h3>Kirish / Ro'yxatdan o'tish</h3>
        <input type="text" id="username" placeholder="Foydalanuvchi nomi"><br>
        <input type="password" id="password" placeholder="Parol"><br>
        <button onclick="login()">Kirish</button>
        <button onclick="register()">Ro'yxatdan o'tish</button>
    </div>

    <!-- Asosiy boshqaruv bo'limi -->
    <div id="app-section" class="box hidden">
        <div style="display:flex; justify-content:space-between; align-items:center;">
            <h3>Yozuvlar ro'yxati</h3>
            <button onclick="logout()">Chiqish</button>
        </div>
        
        <input type="text" id="task-title" placeholder="Yangi vazifa nomi...">
        <button onclick="addTask()">Qo'shish</button>
        
        <ul id="task-list"></ul>
    </div>

    <script>
        const API_URL = "http://127.0.0.1:5000/api";

        function setStatus(msg, isError = true) {
            const el = document.getElementById("status");
            el.style.color = isError ? "red" : "green";
            el.textContent = msg;
        }

        function updateUI() {
            const token = localStorage.getItem("token");
            document.getElementById("auth-section").classList.toggle("hidden", !!token);
            document.getElementById("app-section").classList.toggle("hidden", !token);
            if (token) loadTasks();
        }

        async function register() {
            const username = document.getElementById("username").value;
            const password = document.getElementById("password").value;

            const res = await fetch(`${API_URL}/register`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password })
            });
            const data = await res.json();
            setStatus(data.msg, !res.ok);
        }

        async function login() {
            const username = document.getElementById("username").value;
            const password = document.getElementById("password").value;

            const res = await fetch(`${API_URL}/login`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ username, password })
            });
            const data = await res.json();

            if (res.ok) {
                localStorage.setItem("token", data.access_token);
                setStatus("");
                updateUI();
            } else {
                setStatus(data.msg);
            }
        }

        function logout() {
            localStorage.removeItem("token");
            updateUI();
        }

        async function loadTasks() {
            const token = localStorage.getItem("token");
            const res = await fetch(`${API_URL}/tasks`, {
                headers: { "Authorization": `Bearer ${token}` }
            });

            if (res.status === 401 || res.status === 422) {
                logout();
                return;
            }

            const tasks = await res.json();
            const list = document.getElementById("task-list");
            list.innerHTML = "";

            tasks.forEach(t => {
                const owner = t.username ? ` (${t.username})` : "";
                const li = document.createElement("li");
                li.innerHTML = `
                    <span>${t.title}${owner}</span>
                    <button onclick="deleteTask(${t.id})">O'chirish</button>
                `;
                list.appendChild(li);
            });
        }

        async function addTask() {
            const title = document.getElementById("task-title").value;
            const token = localStorage.getItem("token");

            const res = await fetch(`${API_URL}/tasks`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "Authorization": `Bearer ${token}`
                },
                body: JSON.stringify({ title })
            });

            if (res.ok) {
                document.getElementById("task-title").value = "";
                setStatus("");
                loadTasks();
            } else {
                const data = await res.json();
                setStatus(data.msg);
            }
        }

        async function deleteTask(id) {
            const token = localStorage.getItem("token");
            const res = await fetch(`${API_URL}/tasks/${id}`, {
                method: "DELETE",
                headers: { "Authorization": `Bearer ${token}` }
            });

            if (res.ok) {
                loadTasks();
            } else {
                const data = await res.json();
                setStatus(data.msg);
            }
        }

        // Sahifa yuklanganda token borligini tekshirish
        updateUI();
    </script>
</body>
</html>

```

---

### 4. Avtomatlashtirilgan testlar (`test_app.py`)

Flask `test_client()` yordamida barcha asosiy holatlar (registratsiya/login, egasiga tegishli bo'lmagan yozuvni o'chirishda 403 xatosi va admin ruxsatlari) tekshirilgan.

```python
import os
import tempfile
import pytest
from app import app, init_db


@pytest.fixture
def client():
    db_fd, db_path = tempfile.mkstemp()
    app.config["DATABASE"] = db_path
    app.config["TESTING"] = True

    init_db()

    with app.test_client() as client:
        yield client

    os.close(db_fd)
    os.unlink(db_path)


def register_and_login(client, username, password):
    client.post("/api/register", json={"username": username, "password": password})
    res = client.post("/api/login", json={"username": username, "password": password})
    return res.get_json()["access_token"]


def test_1_register_and_login(client):
    """1-test: Ro'yxatdan o'tish va token olish"""
    reg_res = client.post("/api/register", json={"username": "ali", "password": "secret"})
    assert reg_res.status_code == 201

    login_res = client.post("/api/login", json={"username": "ali", "password": "secret"})
    assert login_res.status_code == 200
    assert "access_token" in login_res.get_json()


def test_2_task_ownership_and_403_on_delete(client):
    """2-test: Foydalanuvchi faqat o'z yozuvini ko'radi va boshqasinikini o'chira olmaydi (403)"""
    token_ali = register_and_login(client, "ali", "1234")
    token_vali = register_and_login(client, "vali", "1234")

    # Ali vazifa yaratadi
    create_res = client.post(
        "/api/tasks",
        json={"title": "Alining maxfiy vazifasi"},
        headers={"Authorization": f"Bearer {token_ali}"}
    )
    assert create_res.status_code == 201
    task_id = create_res.get_json()["id"]

    # Vali ro'yxatni ko'radi (Alining vazifasi ko'rinmasligi kerak)
    vali_tasks = client.get("/api/tasks", headers={"Authorization": f"Bearer {token_vali}"})
    assert vali_tasks.status_code == 200
    assert len(vali_tasks.get_json()) == 0

    # Vali Alining vazifasini o'chirishga urinadi -> 403
    del_res = client.delete(
        f"/api/tasks/{task_id}",
        headers={"Authorization": f"Bearer {token_vali}"}
    )
    assert del_res.status_code == 403


def test_3_admin_role_access(client):
    """3-test: Admin foydalanuvchilar ro'yxatini ko'radi, oddiy user esa 403 oladi"""
    token_user = register_and_login(client, "oddiy_user", "1234")

    # Oddiy foydalanuvchi /api/users ga kira olmaydi
    user_res = client.get("/api/users", headers={"Authorization": f"Bearer {token_user}"})
    assert user_res.status_code == 403

    # Standart admin login qiladi
    admin_login = client.post("/api/login", json={"username": "admin", "password": "admin123"})
    token_admin = admin_login.get_json()["access_token"]

    # Admin barcha foydalanuvchilarni ko'ra oladi
    admin_res = client.get("/api/users", headers={"Authorization": f"Bearer {token_admin}"})
    assert admin_res.status_code == 200
    usernames = [u["username"] for u in admin_res.get_json()]
    assert "admin" in usernames
    assert "oddiy_user" in usernames

```

---

### Ishga tushirish tartibi

1. **Testlarni tekshirish:**
```bash
pytest -v

```


2. **Backend serverni ishga tushirish:**
```bash
python app.py

```


3. **Frontendni ishga tushirish (alohida terminalda):**
```bash
python -m http.server 5500

```


So'ng brauzerda `[http://127.0.0.1:5500](http://127.0.0.1:5500)` manzilini oching. Admin sifatida kirish uchun `admin` / `admin123` ma'lumotlaridan foydalanishingiz mumkin.
