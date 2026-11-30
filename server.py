"""
Project CloBeats Server - Python recreation of Program.cs

Run:
    pip install -r requirements.txt
    python server.py

The first launch interactively creates settings.json. The API uses FastAPI,
SQLite, JWT bearer authentication, PBKDF2 password hashing, per-IP rate limits,
and ZIP validation before accepting song uploads.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import uuid
import zipfile
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Optional
from urllib.parse import urlparse
import stat

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel
import jwt
import uvicorn


BASE_DIR = Path(__file__).resolve().parent
SETTINGS_PATH = BASE_DIR / "settings.json"
GIB = 1024 ** 3
MAX_UPLOAD = 50 * 1024 * 1024
MAX_REQUEST = 55 * 1024 * 1024
MAX_EXPANDED = 500 * 1024 * 1024
JWT_ISSUER = "PJCBSongServer"
JWT_AUDIENCE = "PJCB"


# ---------------------------------------------------------------------------
# First-run settings
# ---------------------------------------------------------------------------

def valid_listen_url(value: str) -> bool:
    try:
        parsed = urlparse(value)
        return (
            parsed.scheme == "http"
            and bool(parsed.hostname)
            and parsed.port is not None
            and 1 <= parsed.port <= 65535
            and not parsed.username
            and not parsed.password
            and not parsed.query
            and not parsed.fragment
            and parsed.path in ("", "/")
        )
    except (ValueError, TypeError):
        return False


def valid_jwt_key(value: str) -> bool:
    try:
        return len(base64.b64decode(value, validate=True)) >= 32
    except Exception:
        return False


def save_settings(settings: dict) -> None:
    temporary = SETTINGS_PATH.with_suffix(".json.tmp")
    temporary.write_text(json.dumps(settings, indent=2), encoding="utf-8")
    os.replace(temporary, SETTINGS_PATH)


def load_or_setup_settings() -> dict:
    if SETTINGS_PATH.exists():
        print("Loading server settings...")
        try:
            settings = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            required = (
                isinstance(settings, dict)
                and isinstance(settings.get("JwtKey"), str)
                and valid_jwt_key(settings["JwtKey"])
                and bool(settings.get("AdminUsername", "").strip())
                and bool(settings.get("AdminPwdHash", "").strip())
                and bool(settings.get("DataDirectory", "").strip())
                and int(settings.get("AllocatedDataSizeBytes", 0)) > 0
                and Path(settings["DataDirectory"]).is_dir()
                and valid_listen_url(settings.get("ListenUrl", ""))
            )
            if not required:
                raise ValueError("One or more settings are missing or invalid.")
            print("Settings loaded successfully.")
            return settings
        except Exception as exc:
            raise RuntimeError(
                f"Cannot load '{SETTINGS_PATH}'. Back up and repair the "
                "settings file before restarting. The file was not overwritten."
            ) from exc

    print("\033[2J\033[H", end="")
    print("=" * 40)
    print("      Project CloBeats Server Setup")
    print("=" * 40)
    print("\nThis is the first launch. Let's configure your server.\n")

    default_dir = Path.home() / ".local" / "share" / "PJCBSongServer_data"
    if os.name == "nt":
        default_dir = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "PJCBSongServer_data"

    print("Where should song ZIPs and SQLite data be stored?")
    print(f"Default: {default_dir}")
    entered = input("Data directory: ").strip().strip('"')
    data_dir = Path(entered).expanduser() if entered else default_dir
    data_dir = data_dir.resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    while True:
        print("\nAllocated data storage limit")
        print("Default: 10 GiB")
        raw = input("Allocated size in GiB: ").strip()
        if not raw:
            allocated = 10 * GIB
            break
        try:
            number = int(raw)
            if 1 <= number <= 1_000_000:
                allocated = number * GIB
                break
        except ValueError:
            pass
        print("Enter a whole number from 1 to 1000000, or press Enter for 10 GiB.")

    while True:
        username = input("\nAdministrator username: ").strip().lower()
        if len(username) <= 254:
            print("Please enter a valid username.")
            break
        

    while True:
        pwd_unhashed = input("\nAdministrator password: ").strip()
        if len(pwd_unhashed) <= 254:
            print("Please enter a valid password.")
            break
        else:
            pwd_hashed = hash_password(pwd_unhashed)

    print("\nServer listening address")
    print("Default: http://127.0.0.1:5080")
    print("For internet hosting, prefer a reverse proxy with HTTPS.")
    print("Example: http://0.0.0.0:5080")
    print("Only choose a public-facing bind address if you understand the network and firewall configuration.")
    raw_url = input("Listen URL: ").strip()
    listen_url = raw_url or "http://127.0.0.1:5080"
    if not valid_listen_url(listen_url):
        raise RuntimeError(
            "Invalid listen URL. Use an HTTP URL such as "
            "http://127.0.0.1:5080 and run setup again."
        )

    settings = {
        "DataDirectory": str(data_dir),
        "AllocatedDataSizeBytes": allocated,
        "ListenUrl": listen_url,
        "JwtKey": base64.b64encode(secrets.token_bytes(48)).decode("ascii"),
        "AdminUsername": username,
        "AdminPwdHash": pwd_hashed,
    }
    save_settings(settings)
    print("\nSetup completed!")
    print(f"Settings: {SETTINGS_PATH}")
    print(f"Data:     {data_dir}")
    print(f"Listen:   {listen_url}")
    print(f"Admin username: {username}")
    print(f"Admin password: {pwd_unhashed}")
    print("\nYour JWT signing key was generated and saved as a random value in the settings file.")
    print("Keep the settings file private and back it up securely.\n")
    return settings


settings = load_or_setup_settings()
DATA_DIR = Path(settings["DataDirectory"])
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "rhythm.db"
JWT_SECRET = base64.b64decode(settings["JwtKey"])
DB_LOCK = threading.RLock()
UPLOAD_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

@contextmanager
def db_connection():
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def initialize_database():
    with DB_LOCK, db_connection() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS Users (
            Id TEXT PRIMARY KEY,
            Username TEXT NOT NULL UNIQUE,
            PasswordHash TEXT NOT NULL,
            Role TEXT NOT NULL DEFAULT 'Player'
        );
        CREATE TABLE IF NOT EXISTS Songs (
            Id TEXT PRIMARY KEY,
            Title TEXT NOT NULL,
            Artist TEXT NOT NULL,
            Charter TEXT NOT NULL DEFAULT '',
            Bpm REAL NOT NULL,
            Difficulty INTEGER NOT NULL,
            DurationMilliseconds INTEGER NOT NULL,
            OwnerId TEXT NOT NULL,
            Status TEXT NOT NULL DEFAULT 'Pending',
            CreatedUtc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_Songs_Status ON Songs(Status);
        CREATE INDEX IF NOT EXISTS IX_Songs_Title ON Songs(Title);
        CREATE TABLE IF NOT EXISTS TextPosts (
            Id TEXT PRIMARY KEY,
            Value TEXT NOT NULL,
            PostedBy TEXT NOT NULL,
            Status TEXT NOT NULL DEFAULT 'Pending',
            CreatedUtc TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS IX_TextPosts_Status ON TextPosts(Status);
        CREATE INDEX IF NOT EXISTS IX_TextPosts_Value ON TextPosts(Value);
        """)


def get_directory_size(directory: Path) -> int:
    total = 0
    for root, _, files in os.walk(directory):
        for filename in files:
            try:
                total += (Path(root) / filename).stat().st_size
            except OSError:
                continue
    return total


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_text(value: Optional[str]) -> Optional[str]:
    return value


# ---------------------------------------------------------------------------
# Password hashing and JWT
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 210_000
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "pbkdf2_sha256${}${}${}".format(
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(derived).decode("ascii"),
    )


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt64, digest64 = stored.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.b64decode(salt64)
        expected = base64.b64decode(digest64)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(rounds)
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def create_token(user: sqlite3.Row) -> str:
    now = utc_now()
    payload = {
        "sub": user["Id"],
        "name": user["Username"],
        "role": user["Role"],
        "iss": JWT_ISSUER,
        "aud": JWT_AUDIENCE,
        "iat": now,
        "exp": now + timedelta(hours=2),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")


def current_user(authorization: Optional[str]) -> dict:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401)
    token = authorization[7:].strip()
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=["HS256"],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
            leeway=30,
        )
        return {
            "id": payload.get("sub"),
            "username": payload.get("name"),
            "role": payload.get("role"),
        }
    except jwt.PyJWTError:
        raise HTTPException(status_code=401)


def require_user(authorization: Optional[str]) -> dict:
    return current_user(authorization)


def require_admin(authorization: Optional[str]) -> dict:
    user = current_user(authorization)
    if user.get("role") != "Admin":
        raise HTTPException(status_code=403)
    return user


# ---------------------------------------------------------------------------
# Simple fixed-window per-IP rate limiter (10/min auth, 5/10min uploads)
# ---------------------------------------------------------------------------

class FixedWindowLimiter:
    def __init__(self):
        self.lock = threading.Lock()
        self.windows: dict[tuple, tuple[float, int]] = {}

    def check(self, ip: str, policy: str, limit: int, seconds: int):
        now = time.monotonic()
        key = (ip, policy)
        with self.lock:
            start, count = self.windows.get(key, (now, 0))
            if now - start >= seconds:
                start, count = now, 0
            if count >= limit:
                raise HTTPException(status_code=429, detail="Too many requests")
            self.windows[key] = (start, count + 1)


limiter = FixedWindowLimiter()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------------------
# Request models and app
# ---------------------------------------------------------------------------

class AuthRequest(BaseModel):
    username: Optional[str] = None
    password: Optional[str] = None


app = FastAPI(
    title="Project CloBeats Server",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)
def require_docs_auth(authorization: Optional[str] = Header(default=None)):
    unauthorized = HTTPException(
        status_code=401,
        headers={"WWW-Authenticate": 'Basic realm="Project CloBeats API", charset="UTF-8"'},
    )
    if not authorization or not authorization.lower().startswith("basic "):
        raise unauthorized
    try:
        decoded = base64.b64decode(authorization[6:].strip(), validate=True).decode("utf-8")
        username, separator, password = decoded.partition(":")
        if not separator:
            raise ValueError("Invalid Basic credentials.")
    except (ValueError, UnicodeDecodeError):
        raise unauthorized

    username_matches = hmac.compare_digest(
        username.strip().casefold().encode("utf-8"),
        settings["AdminUsername"].casefold().encode("utf-8"),
    )
    password_matches = verify_password(password, settings["AdminPwdHash"])
    if not (username_matches and password_matches):
        raise unauthorized


@app.get("/openapi.json", include_in_schema=False)
def openapi_schema(_: None = Depends(require_docs_auth)):
    return JSONResponse(app.openapi())


@app.get("/docs", include_in_schema=False, response_class=HTMLResponse)
def docs(_: None = Depends(require_docs_auth)):
    return get_swagger_ui_html(
        openapi_url="/openapi.json",
        title=f"{app.title} - Swagger UI",
    )


@app.on_event("startup")
def startup():
    initialize_database()


@app.get("/", response_class=HTMLResponse)
def index():
    path = BASE_DIR / "index.html"
    if path.is_file():
        return FileResponse(path, media_type="text/html; charset=utf-8")
    return PlainTextResponse("Nothing to see here")


@app.get("/api/info")
def info():
    with DB_LOCK, db_connection() as db:
        song_count = db.execute(
            "SELECT COUNT(*) FROM Songs WHERE Status='Published'"
        ).fetchone()[0]
        user_count = db.execute("SELECT COUNT(*) FROM Users").fetchone()[0]
    return {
        "status": "online",
        "songCount": song_count,
        "userCount": user_count,
        "dataUsed": get_directory_size(DATA_DIR),
        "dataLimit": int(settings["AllocatedDataSizeBytes"]),
    }


# REGISTER
@app.post("/api/auth/register", status_code=201)
def register(input: AuthRequest, request: Request):
    limiter.check(client_ip(request), "auth", 10, 60)
    username = (input.username or "").strip().lower()
    password = input.password or ""
    if not 5 <= len(username) <= 254:
        raise HTTPException(status_code=400, detail={"error": "A valid username is required."})
    if not 12 <= len(password) <= 128:
        raise HTTPException(status_code=400, detail={"error": "Password must be 12-128 characters."})

    with DB_LOCK, db_connection() as db:
        if db.execute("SELECT 1 FROM Users WHERE Username=?", (username,)).fetchone():
            raise HTTPException(status_code=409, detail={"error": "An account with this username already exists."})
        is_admin = (
            username.casefold() == settings["AdminUsername"].casefold()
            and db.execute("SELECT 1 FROM Users WHERE Role='Admin'").fetchone() is None
        )
        user_id = uuid.uuid4().hex
        role = "Admin" if is_admin else "Player"
        db.execute(
            "INSERT INTO Users(Id,Username,PasswordHash,Role) VALUES(?,?,?,?)",
            (user_id, username, hash_password(password), role),
        )
    return JSONResponse(
        status_code=201,
        content={"id": user_id, "username": username, "role": role},
        headers={"Location": "/api/me"},
    )


# LOGIN
@app.post("/api/auth/login")
def login(input: AuthRequest, request: Request):
    limiter.check(client_ip(request), "auth", 10, 60)
    username = (input.username or "").strip().lower()
    with DB_LOCK, db_connection() as db:
        user = db.execute("SELECT * FROM Users WHERE Username=?", (username,)).fetchone()
        if user is None or not verify_password(input.password or "", user["PasswordHash"]):
            raise HTTPException(status_code=401)
        token = create_token(user)
    return {"accessToken": token, "tokenType": "Bearer", "expiresInSeconds": 7200}


# CURRENT PLAYER
@app.get("/api/me")
def me(authorization: Optional[str] = Header(default=None)):
    user = require_user(authorization)
    return {"id": user["id"], "email": None, "role": user["role"]}


# LIST PUBLISHED SONGS
@app.get("/api/songs")
def list_songs(
    search: Optional[str] = None,
    page: int = Query(1),
    pageSize: int = Query(20),
):
    p = min(max(page, 1), 1_000_000)
    size = min(max(pageSize, 1), 100)
    sql = "SELECT * FROM Songs WHERE Status='Published'"
    params: list = []
    if search and search.strip():
        term = search.strip()[:100]
        sql += " AND (Title LIKE ? OR Artist LIKE ? OR Charter LIKE ?)"
        pattern = f"%{term}%"
        params.extend([pattern, pattern, pattern])
    with DB_LOCK, db_connection() as db:
        total = db.execute("SELECT COUNT(*) FROM (" + sql + ")", params).fetchone()[0]
        rows = db.execute(
            sql + " ORDER BY Title, Id LIMIT ? OFFSET ?",
            params + [size, (p - 1) * size],
        ).fetchall()
    songs = [{
        "id": r["Id"], "title": r["Title"], "artist": r["Artist"],
        "charter": r["Charter"], "bpm": r["Bpm"],
        "difficulty": r["Difficulty"],
        "durationMilliseconds": r["DurationMilliseconds"],
        "createdUtc": r["CreatedUtc"],
    } for r in rows]
    return {"page": p, "pageSize": size, "total": total, "songs": songs}


# LIST USER POSTS (BETA)
@app.get("/api/posts")
def list_posts(
    search: Optional[str] = None,
    page: int = Query(1),
    pageSize: int = Query(20),
):
    p = min(max(page, 1), 1_000_000)
    size = min(max(pageSize, 1), 100)
    sql = "SELECT * FROM TextPosts WHERE Status='Published'"
    params: list = []
    if search and search.strip():
        term = search.strip()[:100]
        sql += " AND (Value LIKE ? OR PostedBy LIKE ?)"
        pattern = f"%{term}%"
        params.extend([pattern, pattern])
    with DB_LOCK, db_connection() as db:
        total = db.execute("SELECT COUNT(*) FROM (" + sql + ")", params).fetchone()[0]
        rows = db.execute(
            sql + " ORDER BY Value, Id LIMIT ? OFFSET ?",
            params + [size, (p - 1) * size],
        ).fetchall()
    posts = [{
        "id": r["Id"], "value": r["Value"], "postedBy": r["PostedBy"],
        "createdUtc": r["CreatedUtc"],
    } for r in rows]
    return {"page": p, "pageSize": size, "total": total, "posts": posts}


def valid_compact_guid(value: str) -> bool:
    try:
        return len(value) == 32 and uuid.UUID(hex=value).hex == value.lower()
    except (ValueError, AttributeError):
        return False


# GET POST BY ID
@app.get("/api/posts/{id}")
def get_post(id: str):
    if not valid_compact_guid(id):
        raise HTTPException(status_code=400)
    with DB_LOCK, db_connection() as db:
        row = db.execute(
            "SELECT * FROM TextPosts WHERE Id=? AND Status='Published'", (id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404)
    return {
        "id": row["Id"], "value": row["Value"],
        "postedBy": row["PostedBy"], "createdUtc": row["CreatedUtc"],
    }


@app.get("/api/lpRand")
def random_post_placeholder():
    return "TODO: get random post value"


# SONG DETAILS
@app.get("/api/songs/{id}")
def song_details(id: str):
    if not valid_compact_guid(id):
        raise HTTPException(status_code=400)
    with DB_LOCK, db_connection() as db:
        row = db.execute(
            "SELECT * FROM Songs WHERE Id=? AND Status='Published'", (id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404)
    return {
        "id": row["Id"], "title": row["Title"], "artist": row["Artist"],
        "charter": row["Charter"], "bpm": row["Bpm"],
        "difficulty": row["Difficulty"],
        "durationMilliseconds": row["DurationMilliseconds"],
        "createdUtc": row["CreatedUtc"],
        "downloadUrl": f"/api/songs/{row['Id']}/download",
    }


def validate_song_zip(path: Path) -> dict:
    """Validate archive contents without extracting the archive."""
    try:
        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()
            if not 1 <= len(entries) <= 1000:
                raise ValueError("Invalid ZIP entry count.")

            total_expanded = 0
            names: set[str] = set()
            for entry in entries:
                name = entry.filename.replace("\\", "/")
                parts = name.split("/")
                if name.startswith("/") or ":" in name or ".." in parts:
                    raise ValueError("Unsafe ZIP path.")
                folded = name.casefold()
                if folded in names:
                    raise ValueError("Duplicate ZIP entry.")
                names.add(folded)

                unix_mode = (entry.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(unix_mode):
                    raise ValueError("Symbolic links are not allowed.")

                total_expanded += entry.file_size
                if total_expanded > MAX_EXPANDED:
                    raise ValueError("Expanded ZIP exceeds 500 MB.")
                if entry.file_size > 0 and (
                    entry.compress_size == 0
                    or entry.file_size > entry.compress_size * 200
                ):
                    raise ValueError("Suspicious compression ratio.")

            metadata = archive.getinfo("song.json") if "song.json" in archive.namelist() else None
            chart = (
                archive.getinfo("notes.mid") if "notes.mid" in archive.namelist()
                else archive.getinfo("notes.chart") if "notes.chart" in archive.namelist()
                else None
            )
            has_audio = any(
                Path(e.filename).suffix.lower() in (".ogg", ".mp3", ".wav")
                for e in entries
            )
            if metadata is None or chart is None or not has_audio:
                raise ValueError(
                    "ZIP must contain song.json, notes.mid/notes.chart, and compatible audio."
                )
            if metadata.file_size > 64 * 1024:
                raise ValueError("song.json is too large.")
            try:
                manifest = json.loads(archive.read(metadata).decode("utf-8-sig"))
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError):
                raise ValueError("song.json contains invalid JSON.")

            if not isinstance(manifest, dict):
                raise ValueError("Invalid song metadata.")
            title = manifest.get("title", "")
            artist = manifest.get("artist", "")
            charter = manifest.get("charter")
            bpm = manifest.get("bpm")
            difficulty = manifest.get("difficulty")
            duration = manifest.get("durationMilliseconds")
            if (
                not isinstance(title, str) or not title.strip() or len(title) > 120
                or not isinstance(artist, str) or not artist.strip() or len(artist) > 120
                or (charter is not None and (not isinstance(charter, str) or len(charter) > 120))
                or isinstance(bpm, bool) or not isinstance(bpm, (int, float))
                or not float("-inf") < float(bpm) < float("inf")
                or not 1 <= float(bpm) <= 1000
                or isinstance(difficulty, bool) or not isinstance(difficulty, int)
                or not 0 <= difficulty <= 100
                or isinstance(duration, bool) or not isinstance(duration, int)
                or not 1 <= duration <= 2_116_800_000
            ):
                raise ValueError("Song metadata is outside allowed limits.")

            return {
                "title": title.strip(),
                "artist": artist.strip(),
                "charter": (charter or "").strip(),
                "bpm": float(bpm),
                "difficulty": difficulty,
                "durationMilliseconds": duration,
            }
    except zipfile.BadZipFile:
        raise ValueError("Invalid ZIP or song metadata.")


# UPLOAD ZIP
@app.post("/api/songs", status_code=201)
async def upload_song(request: Request, file: UploadFile = File(...),
                      authorization: Optional[str] = Header(default=None)):
    user = require_user(authorization)
    limiter.check(client_ip(request), "uploads", 5, 600)
    if not file.filename or Path(file.filename).suffix.lower() != ".zip":
        raise HTTPException(status_code=400, detail={"error": "Only ZIP files are accepted."})

    # Stream to a temporary file and enforce the actual byte limit, not just
    # the Content-Length supplied by the client.
    temp_fd, temp_name = tempfile.mkstemp(prefix="upload-", suffix=".tmp", dir=DATA_DIR)
    os.close(temp_fd)
    temp_path = Path(temp_name)
    size = 0
    try:
        with temp_path.open("wb") as output:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise HTTPException(status_code=400, detail={"error": "ZIP must be 50 MB or smaller."})
                output.write(chunk)
        if size == 0:
            raise HTTPException(status_code=400, detail={"error": "Provide a ZIP in the 'file' field."})

        with UPLOAD_LOCK:
            current_size = get_directory_size(DATA_DIR)
            quota = int(settings["AllocatedDataSizeBytes"])
            if current_size > quota or size > quota - current_size:
                raise HTTPException(
                    status_code=507,
                    detail={"title": "The server's allocated data storage is full."},
                )
            try:
                manifest = validate_song_zip(temp_path)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail={"error": str(exc)})

            song_id = uuid.uuid4().hex
            destination = DATA_DIR / f"{song_id}.zip"
            os.replace(temp_path, destination)
            created = utc_now().isoformat()
            try:
                with DB_LOCK, db_connection() as db:
                    db.execute("""
                        INSERT INTO Songs
                        (Id,Title,Artist,Charter,Bpm,Difficulty,DurationMilliseconds,
                         OwnerId,Status,CreatedUtc)
                        VALUES(?,?,?,?,?,?,?,?,?,?)
                    """, (
                        song_id, manifest["title"], manifest["artist"],
                        manifest["charter"], manifest["bpm"],
                        manifest["difficulty"], manifest["durationMilliseconds"],
                        user["id"], "Pending", created,
                    ))
            except Exception:
                destination.unlink(missing_ok=True)
                raise

        return JSONResponse(
            status_code=201,
            content={
                "id": song_id,
                "status": "Pending",
                "message": "Uploaded. Waiting for moderator approval.",
            },
            headers={"Location": f"/api/songs/{song_id}"},
        )
    finally:
        temp_path.unlink(missing_ok=True)
        await file.close()


# DOWNLOAD PUBLISHED ZIP
@app.get("/api/songs/{id}/download")
def download_song(id: str):
    if not valid_compact_guid(id):
        raise HTTPException(status_code=400)
    with DB_LOCK, db_connection() as db:
        row = db.execute(
            "SELECT Id FROM Songs WHERE Id=? AND Status='Published'", (id,)
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404)
    path = DATA_DIR / f"{id}.zip"
    if not path.is_file():
        raise HTTPException(status_code=404)
    return FileResponse(
        path, media_type="application/zip", filename=f"{id}.zip",
        headers={"Accept-Ranges": "bytes"},
    )


# ADMIN: LIST PENDING UPLOADS
@app.get("/api/admin/songs/pending")
def pending_songs(authorization: Optional[str] = Header(default=None)):
    require_admin(authorization)
    with DB_LOCK, db_connection() as db:
        rows = db.execute("""
            SELECT Id,Title,Artist,Charter,OwnerId,CreatedUtc
            FROM Songs WHERE Status='Pending' ORDER BY CreatedUtc
        """).fetchall()
    return [{
        "id": r["Id"], "title": r["Title"], "artist": r["Artist"],
        "charter": r["Charter"], "ownerId": r["OwnerId"],
        "createdUtc": r["CreatedUtc"],
    } for r in rows]


# ADMIN: PUBLISH SONG
@app.post("/api/admin/songs/{id}/publish")
def publish_song(id: str, authorization: Optional[str] = Header(default=None)):
    require_admin(authorization)
    with DB_LOCK, db_connection() as db:
        song = db.execute("SELECT * FROM Songs WHERE Id=?", (id,)).fetchone()
        if song is None:
            raise HTTPException(status_code=404)
        if not (DATA_DIR / f"{id}.zip").is_file():
            raise HTTPException(status_code=409, detail={"error": "Song ZIP is missing."})
        db.execute("UPDATE Songs SET Status='Published' WHERE Id=?", (id,))
    return {"id": id, "status": "Published"}


# ADMIN: DELETE SONG
@app.delete("/api/admin/songs/{id}", status_code=204)
def delete_song(id: str, authorization: Optional[str] = Header(default=None)):
    require_admin(authorization)
    with DB_LOCK, db_connection() as db:
        song = db.execute("SELECT Id FROM Songs WHERE Id=?", (id,)).fetchone()
        if song is None:
            raise HTTPException(status_code=404)
        db.execute("DELETE FROM Songs WHERE Id=?", (id,))
    (DATA_DIR / f"{id}.zip").unlink(missing_ok=True)
    return Response(status_code=204)


if __name__ == "__main__":
    parsed = urlparse(settings["ListenUrl"])
    uvicorn.run(app, host=parsed.hostname, port=parsed.port, log_level="info")
