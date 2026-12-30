import csv
import hmac
import io
import os
import re
import secrets
import threading
import time
import uuid
from collections import defaultdict, deque
from datetime import date, datetime, timedelta
from decimal import Decimal, InvalidOperation

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)
from PIL import Image, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

load_dotenv()

app = Flask(
    __name__,
    template_folder="Templates",
    static_folder="Static",
    static_url_path="/static",
)
app.secret_key = os.getenv("FLASK_SECRET_KEY") or secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.getenv("FLASK_ENV") == "production"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=7)

UPLOAD_FOLDER = os.path.join(app.root_path, "uploads")
ID_UPLOAD_FOLDER = os.path.join(UPLOAD_FOLDER, "id_proofs")
CROP_UPLOAD_FOLDER = os.path.join(UPLOAD_FOLDER, "crop_photos")
os.makedirs(ID_UPLOAD_FOLDER, exist_ok=True)
os.makedirs(CROP_UPLOAD_FOLDER, exist_ok=True)

DB_CONFIG = dict(
    host=os.getenv("DB_HOST", "localhost"),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "local_farmer_market"),
)

ORDER_STAGES = ["Placed", "Confirmed", "Packed", "Out for delivery", "Delivered"]
VALID_ORDER_STATUSES = tuple(ORDER_STAGES) + ("Cancelled",)
VALID_PAYMENT_STATUSES = ("Pending", "Paid", "Failed")
VALID_PAYMENT_METHODS = ("UPI", "Card", "COD")
VALID_FARMER_STATUSES = ("Approved", "Rejected", "Blocked", "Pending")
VALID_AVAILABILITY = ("Available", "Out of stock")


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

def db():
    return mysql.connector.connect(**DB_CONFIG)


def get_db():
    if "db_conn" not in g or not g.db_conn.is_connected():
        g.db_conn = db()
    return g.db_conn


@app.teardown_appcontext
def close_db(_exc=None):
    con = g.pop("db_conn", None)
    if con is not None and con.is_connected():
        con.close()


def query(sql, params=(), one=False):
    con = get_db()
    cur = con.cursor(dictionary=True)
    try:
        cur.execute(sql, params)
        rows = cur.fetchall()
        return (rows[0] if rows else None) if one else rows
    finally:
        cur.close()


def execute(sql, params=()):
    con = get_db()
    cur = con.cursor()
    try:
        cur.execute(sql, params)
        con.commit()
        return cur.lastrowid
    except Exception:
        con.rollback()
        raise
    finally:
        cur.close()


# ---------------------------------------------------------------------------
# Security, CSRF & validation helpers
# ---------------------------------------------------------------------------

def generate_csrf_token():
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_hex(24)
        session["_csrf_token"] = token
    return token


@app.before_request
def verify_csrf():
    if request.method == "POST":
        if app.config.get("WTF_CSRF_ENABLED") is False:
            return
        expected = session.get("_csrf_token", "")
        submitted = request.form.get("csrf_token") or request.headers.get("X-CSRFToken", "")
        if not expected or not submitted or not hmac.compare_digest(expected, submitted):
            abort(400, "Invalid or missing CSRF token.")


_RATE_LOCK = threading.Lock()
_RATE_BUCKETS = defaultdict(deque)


def is_rate_limited(action_key, limit=20, window_seconds=60):
    if app.config.get("RATE_LIMIT_ENABLED") is False:
        return False
    ip = request.remote_addr or "local"
    bucket_key = (ip, action_key)
    now = time.monotonic()
    with _RATE_LOCK:
        dq = _RATE_BUCKETS[bucket_key]
        while dq and now - dq[0] > window_seconds:
            dq.popleft()
        if len(dq) >= limit:
            return True
        dq.append(now)
    return False


def verify_password(stored_hash, plaintext):
    if not stored_hash or not plaintext:
        return False
    try:
        return check_password_hash(stored_hash, plaintext)
    except (ValueError, TypeError):
        return False


def parse_decimal(value, default=None):
    if value is None:
        return default
    raw = str(value).strip()
    if not raw:
        return default
    try:
        return Decimal(raw)
    except (InvalidOperation, ValueError):
        return default


def parse_int(value, default=None):
    if value is None:
        return default
    try:
        return int(str(value).strip())
    except (ValueError, TypeError):
        return default


def safe_next_url(target, fallback):
    if target and isinstance(target, str) and target.startswith("/") and not target.startswith("//"):
        return target
    return fallback


def is_valid_mobile(mobile):
    return bool(mobile and re.fullmatch(r"\d{10,15}", mobile))


def is_valid_email(email):
    return bool(email and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email))


def is_valid_pincode(pincode):
    return not pincode or bool(re.fullmatch(r"\d{5,10}", pincode))


# ---------------------------------------------------------------------------
# Upload helpers
# ---------------------------------------------------------------------------

def save_upload(file, folder, allowed):
    if not file or not file.filename:
        return None
    name = secure_filename(file.filename)
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in allowed:
        raise ValueError("Unsupported file type.")

    file.stream.seek(0)
    if ext == "pdf":
        header = file.stream.read(5)
        file.stream.seek(0)
        if header != b"%PDF-":
            raise ValueError("Uploaded file is not a valid PDF document.")
    else:
        try:
            with Image.open(file.stream) as img:
                img.verify()
            file.stream.seek(0)
        except (UnidentifiedImageError, OSError, ValueError):
            raise ValueError("Uploaded file is not a valid image.")

    filename = f"{uuid.uuid4().hex}.{ext}"
    file.save(os.path.join(folder, filename))
    return filename


def remove_upload(folder, filename):
    if not filename:
        return
    clean = secure_filename(filename)
    if clean != filename:
        return
    path = os.path.join(folder, clean)
    if os.path.isfile(path):
        try:
            os.remove(path)
        except OSError:
            pass


def crop_photo_url(filename):
    if not filename:
        return None
    clean = secure_filename(filename)
    if clean != filename:
        return None
    if os.path.isfile(os.path.join(CROP_UPLOAD_FOLDER, clean)):
        return url_for("serve_crop_photo", filename=clean)
    return None


# ---------------------------------------------------------------------------
# Auth & session helpers
# ---------------------------------------------------------------------------

def current_farmer():
    if session.get("role") != "farmer":
        return None
    uid = session.get("user_id")
    if not uid:
        return None
    farmer = query(
        "SELECT * FROM farmer WHERE farmer_id=%s AND status='Approved'",
        (uid,),
        one=True,
    )
    if not farmer:
        session.clear()
        return None
    return farmer


def current_consumer():
    if session.get("role") != "consumer":
        return None
    uid = session.get("user_id")
    if not uid:
        return None
    consumer = query("SELECT * FROM consumer WHERE consumer_id=%s", (uid,), one=True)
    if not consumer:
        session.clear()
        return None
    return consumer


def current_admin():
    if session.get("role") != "admin":
        return None
    uid = session.get("user_id")
    if not uid:
        return None
    admin = query(
        "SELECT admin_id, admin_name, email FROM admin WHERE admin_id=%s",
        (uid,),
        one=True,
    )
    if not admin:
        session.clear()
        return None
    return admin


def require_role(role):
    if role == "admin":
        return current_admin() is not None
    if role == "farmer":
        return current_farmer() is not None
    if role == "consumer":
        return current_consumer() is not None
    return session.get("role") == role


def is_consumer_or_guest():
    if current_consumer() is not None:
        return True
    return session.get("role") == "guest"


def user_initial(name, fallback="U"):
    if not name or not str(name).strip():
        return fallback
    return str(name).strip()[0].upper()


# ---------------------------------------------------------------------------
# Notification & domain helpers
# ---------------------------------------------------------------------------

def add_notification(user_role, user_id, title, message, link=None):
    try:
        execute(
            """INSERT INTO notifications (user_role, user_id, title, message, link)
               VALUES (%s, %s, %s, %s, %s)""",
            (user_role, user_id, title[:150], message[:255], link),
        )
    except mysql.connector.Error as e:
        app.logger.warning("Notification insert skipped: %s", e)


def notify_admins(title, message, link=None):
    try:
        admins = query("SELECT admin_id FROM admin")
        for adm in admins:
            add_notification("admin", adm["admin_id"], title, message, link)
    except mysql.connector.Error as e:
        app.logger.warning("Admin notification skipped: %s", e)


def get_unread_count():
    role = session.get("role")
    uid = session.get("user_id")
    if role not in ("farmer", "consumer", "admin") or not uid:
        return 0
    try:
        row = query(
            "SELECT COUNT(*) AS n FROM notifications WHERE user_role=%s AND user_id=%s AND is_read=0",
            (role, uid),
            one=True,
        )
        return int(row["n"]) if row else 0
    except mysql.connector.Error:
        return 0


def get_categories_list():
    rows = query("SELECT category_name FROM categories ORDER BY category_name")
    names = [r["category_name"] for r in rows]
    for fallback in ("Vegetables", "Fruits", "Grains"):
        if fallback not in names:
            names.append(fallback)
    return names


def build_timeline_steps(order_status):
    labels = {
        "Placed": ("Order placed", "Waiting for farmer confirmation"),
        "Confirmed": ("Farmer confirmed", "Farmer accepted your order"),
        "Packed": ("Packed and ready", "Produce is packed for dispatch"),
        "Out for delivery": ("Out for delivery", "On the way to your location"),
        "Delivered": ("Delivered", "Order completed"),
    }
    if order_status == "Cancelled":
        return [
            {
                "key": "Cancelled",
                "label": "Order cancelled",
                "detail": "This order was cancelled.",
                "state": "cancelled",
            }
        ]

    current_idx = ORDER_STAGES.index(order_status) if order_status in ORDER_STAGES else 0
    steps = []
    for idx, stage in enumerate(ORDER_STAGES):
        title, detail = labels[stage]
        if idx < current_idx or (stage == "Delivered" and current_idx == len(ORDER_STAGES) - 1):
            state = "completed"
        elif idx == current_idx:
            state = "active"
        else:
            state = "pending"
        steps.append({"key": stage, "label": title, "detail": detail, "state": state})
    return steps


def build_price_chart(crop_name):
    rows = query(
        """SELECT price_date, AVG(average_price) AS avg_p
           FROM market_prices
           WHERE crop_name LIKE %s
           GROUP BY price_date
           ORDER BY price_date DESC
           LIMIT 7""",
        ("%" + crop_name + "%",),
    )
    if not rows:
        return "", [], []
    rows = list(reversed(rows))
    prices = [float(r["avg_p"]) for r in rows]
    days = [r["price_date"].strftime("%d %b") for r in rows]
    min_p = min(prices)
    max_p = max(prices)
    span = (max_p - min_p) or 1.0
    width = 260.0
    x_start = 20.0
    n = len(prices)
    coords = []
    for idx, p in enumerate(prices):
        x = x_start + (width * idx / (n - 1)) if n > 1 else x_start + width / 2.0
        y = 110.0 - ((p - min_p) / span) * 75.0
        coords.append({"x": round(x, 1), "y": round(y, 1), "price": round(p, 2), "date": days[idx]})
    points = " ".join(f"{c['x']},{c['y']}" for c in coords)
    return points, coords, days


def format_qty(qty_dec):
    if qty_dec == qty_dec.to_integral_value():
        return int(qty_dec)
    return float(qty_dec.normalize())


def cart_data():
    cart = session.get("cart", {})
    if not isinstance(cart, dict):
        return []
    result = []
    cleaned_cart = {}
    for key, raw_qty in cart.items():
        crop_id = parse_int(key)
        qty = parse_decimal(raw_qty)
        if not crop_id or not qty or qty <= 0:
            continue
        crop = query(
            """SELECT c.crop_id, c.farmer_id, c.crop_name, c.freshness_type,
                      c.price_per_kg, c.quantity_kg, c.photo,
                      f.farm_name, f.full_name, f.mobile, f.state, f.district
               FROM crops c
               JOIN farmer f ON c.farmer_id = f.farmer_id
               WHERE c.crop_id = %s
                 AND c.availability = 'Available'
                 AND c.quantity_kg > 0
                 AND f.status = 'Approved'""",
            (crop_id,),
            one=True,
        )
        if not crop:
            continue
        max_stock = Decimal(str(crop["quantity_kg"]))
        capped_qty = min(qty, max_stock)
        if capped_qty <= 0:
            continue
        qty_display = format_qty(capped_qty)
        cleaned_cart[str(crop_id)] = qty_display
        crop.update(
            key=str(crop_id),
            quantity=qty_display,
            quantity_decimal=capped_qty,
            name=crop["crop_name"],
            price=crop["price_per_kg"],
            harvest=crop.get("freshness_type") or "Fresh",
        )
        result.append(crop)
    if cleaned_cart != cart:
        session["cart"] = cleaned_cart
    return result


def totals(items, delivery_fee=0):
    subtotal = sum(
        (Decimal(str(i["price_per_kg"])) * Decimal(str(i["quantity"])) for i in items),
        Decimal("0.00"),
    ).quantize(Decimal("0.01"))
    discount = (subtotal * Decimal("0.05")).quantize(Decimal("0.01")) if subtotal >= Decimal("300") else Decimal("0.00")
    fee = Decimal(str(delivery_fee)).quantize(Decimal("0.01"))
    return subtotal, discount, fee, (subtotal - discount + fee).quantize(Decimal("0.01"))


@app.context_processor
def inject_globals():
    cart = session.get("cart", {})
    cart_count = len(cart) if isinstance(cart, dict) else 0
    return {
        "csrf_token": generate_csrf_token,
        "crop_photo_url": crop_photo_url,
        "unread_notifications": get_unread_count(),
        "cart_count": cart_count,
        "current_role": session.get("role"),
    }


# ---------------------------------------------------------------------------
# Public & authentication routes
# ---------------------------------------------------------------------------

@app.route("/")
def home():
    return render_template("01_index.html")


@app.route("/login/<role>")
def role_login(role):
    if role == "farmer":
        return redirect(url_for("farmer_login"))
    if role == "consumer":
        return redirect(url_for("consumer_login"))
    if role == "admin":
        return redirect(url_for("admin_login"))
    return "Invalid role", 404


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    error = success = None
    role = request.values.get("role", "consumer")
    if request.method == "POST":
        if is_rate_limited("forgot_password"):
            return render_template(
                "22_forgot_password.html",
                error="Too many attempts. Please wait a minute and try again.",
                success=None,
                role=role,
            ), 429
        role = request.form.get("role", "consumer").strip().lower()
        email = request.form.get("email", "").strip().lower()
        mobile = request.form.get("mobile", "").strip()
        new_pw = request.form.get("new_password", "")
        confirm_pw = request.form.get("confirm_password", "")

        if role == "admin":
            error = "Admin passwords can only be managed via create_admin.py."
        elif role not in ("farmer", "consumer"):
            error = "Please select a valid account type."
        elif not email or not mobile:
            error = "Please enter both your registered email and mobile number."
        elif len(new_pw) < 8:
            error = "New password must contain at least 8 characters."
        elif new_pw != confirm_pw:
            error = "Passwords do not match."
        else:
            table = "farmer" if role == "farmer" else "consumer"
            id_col = "farmer_id" if role == "farmer" else "consumer_id"
            user = query(
                f"SELECT {id_col} FROM {table} WHERE LOWER(email)=%s AND mobile=%s",
                (email, mobile),
                one=True,
            )
            if not user:
                error = "No matching account was found with that email and mobile number."
            else:
                execute(
                    f"UPDATE {table} SET password=%s WHERE {id_col}=%s",
                    (generate_password_hash(new_pw), user[id_col]),
                )
                success = "Password updated successfully. You can now log in."
    return render_template("22_forgot_password.html", error=error, success=success, role=role)


@app.route("/uploads/crop-photos/<filename>")
def serve_crop_photo(filename):
    clean = secure_filename(filename)
    if not clean or clean != filename:
        abort(404)
    path = os.path.join(CROP_UPLOAD_FOLDER, clean)
    if not os.path.isfile(path):
        abort(404)
    return send_from_directory(CROP_UPLOAD_FOLDER, clean)


@app.route("/admin/id-proof/<int:farmer_id>")
def admin_id_proof(farmer_id):
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    farmer = query("SELECT id_proof FROM farmer WHERE farmer_id=%s", (farmer_id,), one=True)
    if not farmer or not farmer.get("id_proof"):
        return "No ID proof uploaded for this farmer.", 404
    clean = secure_filename(farmer["id_proof"])
    if not clean or clean != farmer["id_proof"]:
        return "Invalid ID proof file path.", 404
    path = os.path.join(ID_UPLOAD_FOLDER, clean)
    if not os.path.isfile(path):
        return "ID proof file is not stored on disk (sample record).", 404
    return send_from_directory(ID_UPLOAD_FOLDER, clean)


@app.route("/api/market-price-hint")
def api_market_price_hint():
    if not (require_role("farmer") or require_role("admin")):
        return jsonify({"error": "Unauthorized"}), 401
    crop_name = request.args.get("crop_name", "").strip()
    state = request.args.get("state", "").strip()
    district = request.args.get("district", "").strip()
    row = None
    if crop_name and state and district:
        row = query(
            """SELECT crop_name, state, district, lowest_price, average_price, highest_price, price_date
               FROM market_prices
               WHERE LOWER(crop_name)=%s AND LOWER(state)=%s AND LOWER(district)=%s
               ORDER BY price_date DESC LIMIT 1""",
            (crop_name.lower(), state.lower(), district.lower()),
            one=True,
        )
    if not row and crop_name:
        row = query(
            """SELECT crop_name, state, district, lowest_price, average_price, highest_price, price_date
               FROM market_prices
               WHERE LOWER(crop_name)=%s
               ORDER BY price_date DESC LIMIT 1""",
            (crop_name.lower(),),
            one=True,
        )
    if not row:
        return jsonify({"found": False})
    return jsonify(
        {
            "found": True,
            "crop_name": row["crop_name"],
            "state": row["state"],
            "district": row["district"],
            "lowest_price": float(row["lowest_price"]),
            "average_price": float(row["average_price"]),
            "highest_price": float(row["highest_price"]),
            "price_date": row["price_date"].isoformat(),
        }
    )


# ---------------------------------------------------------------------------
# Farmer routes
# ---------------------------------------------------------------------------

@app.route("/farmer/login", methods=["GET", "POST"])
def farmer_login():
    error = success = None
    if request.method == "POST":
        if is_rate_limited("farmer_login"):
            return render_template(
                "03_farmer_login.html",
                error="Too many login attempts. Please wait a minute and try again.",
                success=None,
            ), 429
        identity = (request.form.get("username") or request.form.get("email") or "").strip()
        password = request.form.get("password", "")
        remember = bool(request.form.get("remember"))
        farmer = query(
            "SELECT * FROM farmer WHERE LOWER(email)=%s OR mobile=%s",
            (identity.lower(), identity),
            one=True,
        )
        if farmer and verify_password(farmer["password"], password):
            if farmer["status"] != "Approved":
                error = f'Your account is {farmer["status"].lower()}. Please wait for admin approval.'
            else:
                session.clear()
                session.permanent = remember
                session.update(role="farmer", user_id=farmer["farmer_id"])
                return redirect(url_for("farmer_dashboard"))
        else:
            error = "Invalid email/mobile number or password."
    return render_template("03_farmer_login.html", error=error, success=success)


@app.route("/farmer/register", methods=["GET", "POST"])
def farmer_register():
    message = error = None
    form_data = {}
    if request.method == "POST":
        if is_rate_limited("farmer_register"):
            return render_template(
                "04_farmer_register.html",
                message="Too many registration attempts. Please wait a minute and try again.",
                error="Too many registration attempts. Please wait a minute and try again.",
                form_data={},
            ), 429
        f = request.form
        form_data = {k: f.get(k, "").strip() for k in f}
        password = f.get("password", "")
        full_name = f.get("full_name", "").strip()
        mobile = f.get("mobile", "").strip()
        email = f.get("email", "").strip().lower()
        state = f.get("state", "").strip()
        district = f.get("district", "").strip()
        pincode = f.get("pincode", "").strip()

        if not full_name or not state or not district:
            error = "Full name, state, and district are required."
        elif not is_valid_mobile(mobile):
            error = "Please enter a valid 10 to 15 digit mobile number."
        elif not is_valid_email(email):
            error = "Please enter a valid email address."
        elif not is_valid_pincode(pincode):
            error = "Please enter a valid numeric PIN code."
        elif password != f.get("confirm_password"):
            error = "Passwords do not match."
        elif len(password) < 8:
            error = "Password must contain at least 8 characters."
        else:
            proof = None
            try:
                proof = save_upload(request.files.get("id_proof"), ID_UPLOAD_FOLDER, {"pdf", "jpg", "jpeg", "png"})
                if not proof:
                    raise ValueError("Please upload your ID proof.")
                farmer_id = execute(
                    """INSERT INTO farmer
                       (full_name, mobile, email, password, farm_name, state, district,
                        village, pincode, farm_location, main_crops, id_proof, status)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'Pending')""",
                    (
                        full_name,
                        mobile,
                        email,
                        generate_password_hash(password),
                        f.get("farm_name", "").strip(),
                        state,
                        district,
                        f.get("village", "").strip(),
                        pincode,
                        f.get("farm_location", "").strip(),
                        f.get("main_crops", "").strip(),
                        proof,
                    ),
                )
                notify_admins(
                    "New farmer registration",
                    f"{full_name} ({district}, {state}) submitted ID proof for approval.",
                    url_for("admin_farmers_users"),
                )
                add_notification(
                    "farmer",
                    farmer_id,
                    "Registration submitted",
                    "Your account is pending admin verification.",
                    url_for("farmer_login"),
                )
                message = "Registration submitted. Your account will be available after admin approval."
                form_data = {}
            except ValueError as e:
                remove_upload(ID_UPLOAD_FOLDER, proof)
                error = str(e)
            except mysql.connector.IntegrityError:
                remove_upload(ID_UPLOAD_FOLDER, proof)
                error = "That mobile number or email is already registered."
            except mysql.connector.Error as e:
                remove_upload(ID_UPLOAD_FOLDER, proof)
                app.logger.exception(e)
                error = "Could not save your registration. Check the MySQL connection and try again."
    return render_template(
        "04_farmer_register.html",
        message=message or error,
        error=error,
        form_data=form_data,
    )


@app.route("/farmer/logout", methods=["GET", "POST"])
def farmer_logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/farmer/dashboard")
def farmer_dashboard():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))

    crops = query("SELECT * FROM crops WHERE farmer_id=%s ORDER BY crop_id DESC", (farmer["farmer_id"],))
    order_row = query(
        """SELECT COUNT(DISTINCT o.order_id) AS n
           FROM orders o
           JOIN order_items oi ON oi.order_id = o.order_id
           JOIN crops c ON oi.crop_id = c.crop_id
           WHERE c.farmer_id = %s
             AND o.order_date >= NOW() - INTERVAL 7 DAY
             AND o.order_status <> 'Cancelled'""",
        (farmer["farmer_id"],),
        one=True,
    )
    inq_row = query(
        "SELECT COUNT(*) AS n FROM inquiries WHERE farmer_id=%s AND status='Open'",
        (farmer["farmer_id"],),
        one=True,
    )
    rev_row = query(
        "SELECT ROUND(AVG(rating), 1) AS avg_r, COUNT(*) AS cnt FROM reviews WHERE farmer_id=%s",
        (farmer["farmer_id"],),
        one=True,
    )
    rating_display = f"{rev_row['avg_r']} ★" if rev_row and rev_row["cnt"] else "—"

    stats = {
        "active": sum(1 for c in crops if c["availability"] == "Available" and Decimal(str(c["quantity_kg"])) > 0),
        "inquiries": int(inq_row["n"]) if inq_row else 0,
        "orders": int(order_row["n"]) if order_row else 0,
        "rating": rating_display,
    }

    market = []
    for c in crops[:4]:
        m = query(
            """SELECT average_price
               FROM market_prices
               WHERE LOWER(crop_name)=%s AND LOWER(state)=%s AND LOWER(district)=%s
               ORDER BY price_date DESC LIMIT 1""",
            (c["crop_name"].lower(), farmer["state"].lower(), farmer["district"].lower()),
            one=True,
        )
        avg_val = m["average_price"] if m else None
        diff_label = "No market data"
        if avg_val is not None:
            price = Decimal(str(c["price_per_kg"]))
            avg_d = Decimal(str(avg_val))
            if price > avg_d:
                diff_label = "Above average"
            elif price < avg_d:
                diff_label = "Below average"
            else:
                diff_label = "Competitive"
        market.append(
            {
                "crop": c["crop_name"],
                "price": c["price_per_kg"],
                "average": avg_val,
                "stock": c["quantity_kg"],
                "status": c["availability"],
                "diff_label": diff_label,
            }
        )

    recent_orders = query(
        """SELECT o.order_id, o.order_date, o.order_status,
                  con.full_name AS consumer_name,
                  GROUP_CONCAT(CONCAT(c.crop_name, ' ', oi.quantity_kg, ' kg') SEPARATOR ', ') AS items_summary,
                  SUM(oi.subtotal) AS total_amount
           FROM orders o
           JOIN order_items oi ON oi.order_id = o.order_id
           JOIN crops c ON oi.crop_id = c.crop_id
           JOIN consumer con ON o.consumer_id = con.consumer_id
           WHERE c.farmer_id = %s
           GROUP BY o.order_id, o.order_date, o.order_status, con.full_name
           ORDER BY o.order_date DESC
           LIMIT 5""",
        (farmer["farmer_id"],),
    )

    name_parts = farmer["full_name"].strip().split()
    farmer_name = name_parts[0] if name_parts else "Farmer"
    return render_template(
        "05_farmer_dashboard.html",
        farmer=farmer,
        farmer_name=farmer_name,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        stats=stats,
        market=market,
        recent_orders=recent_orders,
    )


@app.route("/farmer/crops")
def my_crops():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    crops = query("SELECT * FROM crops WHERE farmer_id=%s ORDER BY crop_id DESC", (farmer["farmer_id"],))
    error = session.pop("crop_error", None)
    success = session.pop("crop_success", None)
    return render_template(
        "06_my_crops.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        crops=crops,
        error=error,
        success=success,
    )


@app.route("/farmer/crops/add", methods=["GET", "POST"])
def add_crop():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    error = None
    form_data = {}
    categories = get_categories_list()

    if request.method == "POST":
        f = request.form
        form_data = {k: f.get(k, "").strip() for k in f}
        crop_name = f.get("crop_name", "").strip()
        category = f.get("category", "").strip()
        freshness = f.get("freshness", "").strip() or "Fresh"
        harvest_date = f.get("harvest_date", "").strip() or None
        qty = parse_decimal(f.get("quantity"))
        price = parse_decimal(f.get("price"))
        availability = f.get("availability", "Available").strip()
        if availability not in VALID_AVAILABILITY:
            availability = "Available"

        if not crop_name or not category:
            error = "Crop name and category are required."
        elif qty is None or qty < 0:
            error = "Please enter a valid non-negative quantity in kg."
        elif price is None or price <= 0:
            error = "Please enter a valid price per kg greater than 0."
        else:
            if qty == 0:
                availability = "Out of stock"
            photo = None
            try:
                photo = save_upload(request.files.get("crop_photo"), CROP_UPLOAD_FOLDER, {"jpg", "jpeg", "png", "webp"})
                execute(
                    """INSERT INTO crops
                       (farmer_id, crop_name, category, freshness_type, harvest_date,
                        quantity_kg, price_per_kg, pickup_location, description, photo, availability)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (
                        farmer["farmer_id"],
                        crop_name,
                        category,
                        freshness,
                        harvest_date,
                        qty,
                        price,
                        f.get("location", "").strip() or farmer["farm_location"],
                        f.get("description", "").strip(),
                        photo,
                        availability,
                    ),
                )
                session["crop_success"] = f"{crop_name} added to your crops."
                return redirect(url_for("my_crops"))
            except ValueError as e:
                remove_upload(CROP_UPLOAD_FOLDER, photo)
                error = str(e)
            except mysql.connector.Error as e:
                remove_upload(CROP_UPLOAD_FOLDER, photo)
                app.logger.warning("add_crop SQL error: %s", e)
                error = "Please check the crop details (including harvest date) and try again."

    selected_crop_name = form_data.get("crop_name") or ""
    market = None
    if selected_crop_name:
        market = query(
            """SELECT crop_name, lowest_price, average_price, highest_price, price_date
               FROM market_prices
               WHERE LOWER(crop_name)=%s AND LOWER(state)=%s AND LOWER(district)=%s
               ORDER BY price_date DESC LIMIT 1""",
            (selected_crop_name.lower(), farmer["state"].lower(), farmer["district"].lower()),
            one=True,
        )
    if not market:
        market = query(
            """SELECT crop_name, lowest_price, average_price, highest_price, price_date
               FROM market_prices
               WHERE LOWER(state)=%s AND LOWER(district)=%s
               ORDER BY price_date DESC LIMIT 1""",
            (farmer["state"].lower(), farmer["district"].lower()),
            one=True,
        )

    return render_template(
        "07_add_crop.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        categories=categories,
        market=market,
        error=error,
        form_data=form_data,
    )


@app.route("/farmer/crops/edit/<int:crop_id>", methods=["GET", "POST"])
def edit_crop(crop_id):
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    crop = query(
        "SELECT * FROM crops WHERE crop_id=%s AND farmer_id=%s",
        (crop_id, farmer["farmer_id"]),
        one=True,
    )
    if not crop:
        session["crop_error"] = "Crop not found."
        return redirect(url_for("my_crops"))

    categories = get_categories_list()
    error = None

    if request.method == "POST":
        f = request.form
        crop_name = f.get("crop_name", "").strip()
        category = f.get("category", "").strip()
        freshness = f.get("freshness", "").strip() or crop.get("freshness_type") or "Fresh"
        harvest_date = f.get("harvest_date", "").strip() or None
        qty = parse_decimal(f.get("quantity"))
        price = parse_decimal(f.get("price"))
        availability = f.get("availability", crop["availability"]).strip()
        if availability not in VALID_AVAILABILITY:
            availability = "Available"

        if not crop_name or not category:
            error = "Crop name and category are required."
        elif qty is None or qty < 0:
            error = "Please enter a valid non-negative quantity in kg."
        elif price is None or price <= 0:
            error = "Please enter a valid price per kg greater than 0."
        else:
            if qty == 0:
                availability = "Out of stock"
            new_photo = None
            old_photo = crop.get("photo")
            try:
                new_photo = save_upload(request.files.get("crop_photo"), CROP_UPLOAD_FOLDER, {"jpg", "jpeg", "png", "webp"})
                photo_to_save = new_photo or old_photo
                execute(
                    """UPDATE crops
                       SET crop_name=%s, category=%s, freshness_type=%s, harvest_date=%s,
                           quantity_kg=%s, price_per_kg=%s, pickup_location=%s,
                           description=%s, photo=%s, availability=%s
                       WHERE crop_id=%s AND farmer_id=%s""",
                    (
                        crop_name,
                        category,
                        freshness,
                        harvest_date,
                        qty,
                        price,
                        f.get("location", "").strip() or farmer["farm_location"],
                        f.get("description", "").strip(),
                        photo_to_save,
                        availability,
                        crop_id,
                        farmer["farmer_id"],
                    ),
                )
                if new_photo and old_photo and old_photo != new_photo:
                    remove_upload(CROP_UPLOAD_FOLDER, old_photo)
                session["crop_success"] = f"{crop_name} updated successfully."
                return redirect(url_for("my_crops"))
            except ValueError as e:
                remove_upload(CROP_UPLOAD_FOLDER, new_photo)
                error = str(e)
            except mysql.connector.Error as e:
                remove_upload(CROP_UPLOAD_FOLDER, new_photo)
                app.logger.warning("edit_crop SQL error: %s", e)
                error = "Could not update crop. Please verify your entries."

    market = query(
        """SELECT crop_name, lowest_price, average_price, highest_price, price_date
           FROM market_prices
           WHERE LOWER(crop_name)=%s AND LOWER(state)=%s AND LOWER(district)=%s
           ORDER BY price_date DESC LIMIT 1""",
        (crop["crop_name"].lower(), farmer["state"].lower(), farmer["district"].lower()),
        one=True,
    )
    return render_template(
        "23_edit_crop.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        crop=crop,
        categories=categories,
        market=market,
        error=error,
    )


@app.route("/farmer/crops/delete/<int:crop_id>", methods=["POST"])
def delete_crop(crop_id):
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    crop = query(
        "SELECT crop_id, crop_name, photo FROM crops WHERE crop_id=%s AND farmer_id=%s",
        (crop_id, farmer["farmer_id"]),
        one=True,
    )
    if not crop:
        session["crop_error"] = "Crop not found."
        return redirect(url_for("my_crops"))

    try:
        execute("DELETE FROM crops WHERE crop_id=%s AND farmer_id=%s", (crop_id, farmer["farmer_id"]))
        remove_upload(CROP_UPLOAD_FOLDER, crop.get("photo"))
        session["crop_success"] = f"{crop['crop_name']} deleted."
    except mysql.connector.IntegrityError:
        execute(
            "UPDATE crops SET availability='Out of stock' WHERE crop_id=%s AND farmer_id=%s",
            (crop_id, farmer["farmer_id"]),
        )
        session["crop_error"] = (
            f"{crop['crop_name']} has existing customer orders and cannot be deleted; "
            "it has been marked Out of stock instead."
        )
    return redirect(url_for("my_crops"))


@app.route("/farmer/orders", methods=["GET", "POST"])
def farmer_orders():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    error = success = None

    if request.method == "POST":
        action = request.form.get("action")
        if action == "order_status":
            order_id = parse_int(request.form.get("order_id"))
            item_id = parse_int(request.form.get("item_id"))
            new_status = request.form.get("status", "").strip()
            if new_status not in VALID_ORDER_STATUSES:
                error = "Invalid order status selected."
            elif not order_id:
                error = "Invalid order reference."
            else:
                con = get_db()
                cur = con.cursor(dictionary=True)
                try:
                    if item_id:
                        cur.execute(
                            """SELECT oi.item_id, oi.order_id, oi.crop_id, oi.quantity_kg, oi.item_status,
                                      o.consumer_id
                               FROM order_items oi
                               JOIN crops c ON oi.crop_id = c.crop_id
                               JOIN orders o ON oi.order_id = o.order_id
                               WHERE oi.item_id=%s AND oi.order_id=%s AND c.farmer_id=%s
                               FOR UPDATE""",
                            (item_id, order_id, farmer["farmer_id"]),
                        )
                        target_items = cur.fetchall()
                    else:
                        cur.execute(
                            """SELECT oi.item_id, oi.order_id, oi.crop_id, oi.quantity_kg, oi.item_status,
                                      o.consumer_id
                               FROM order_items oi
                               JOIN crops c ON oi.crop_id = c.crop_id
                               JOIN orders o ON oi.order_id = o.order_id
                               WHERE oi.order_id=%s AND c.farmer_id=%s
                               FOR UPDATE""",
                            (order_id, farmer["farmer_id"]),
                        )
                        target_items = cur.fetchall()

                    if not target_items:
                        error = "No matching order items found for your farm."
                    else:
                        consumer_id = target_items[0]["consumer_id"]
                        for it in target_items:
                            prev = it["item_status"]
                            if prev == new_status:
                                continue
                            if new_status == "Cancelled" and prev != "Cancelled":
                                cur.execute(
                                    """UPDATE crops
                                       SET quantity_kg = quantity_kg + %s,
                                           availability = 'Available'
                                       WHERE crop_id = %s""",
                                    (it["quantity_kg"], it["crop_id"]),
                                )
                            cur.execute(
                                "UPDATE order_items SET item_status=%s WHERE item_id=%s",
                                (new_status, it["item_id"]),
                            )

                        cur.execute(
                            "SELECT item_status FROM order_items WHERE order_id=%s",
                            (order_id,),
                        )
                        all_statuses = [r["item_status"] for r in cur.fetchall()]
                        active_statuses = [s for s in all_statuses if s != "Cancelled"]
                        if not active_statuses:
                            overall = "Cancelled"
                        else:
                            overall = min(
                                active_statuses,
                                key=lambda s: ORDER_STAGES.index(s) if s in ORDER_STAGES else 0,
                            )
                        cur.execute(
                            "UPDATE orders SET order_status=%s WHERE order_id=%s",
                            (overall, order_id),
                        )
                        con.commit()
                        add_notification(
                            "consumer",
                            consumer_id,
                            f"Order #LM-{order_id} updated",
                            f"Status is now {overall}.",
                            url_for("consumer_order_detail", order_id=order_id),
                        )
                        success = f"Order #LM-{order_id} updated to {new_status}."
                except mysql.connector.Error as e:
                    con.rollback()
                    app.logger.exception(e)
                    error = "Could not update order status."
                finally:
                    cur.close()

        elif action == "reply_inquiry":
            inquiry_id = parse_int(request.form.get("inquiry_id"))
            reply_text = request.form.get("reply", "").strip()
            if not inquiry_id or not reply_text:
                error = "Please enter a reply message."
            else:
                inq = query(
                    "SELECT inquiry_id, consumer_id FROM inquiries WHERE inquiry_id=%s AND farmer_id=%s",
                    (inquiry_id, farmer["farmer_id"]),
                    one=True,
                )
                if not inq:
                    error = "Inquiry not found."
                else:
                    execute(
                        "UPDATE inquiries SET reply=%s, status='Replied' WHERE inquiry_id=%s AND farmer_id=%s",
                        (reply_text, inquiry_id, farmer["farmer_id"]),
                    )
                    add_notification(
                        "consumer",
                        inq["consumer_id"],
                        "Farmer replied to your inquiry",
                        f"{farmer['farm_name'] or farmer['full_name']}: {reply_text[:120]}",
                        url_for("consumer_notifications"),
                    )
                    success = "Reply sent to consumer."

    orders = query(
        """SELECT oi.item_id, oi.order_id, oi.quantity_kg, oi.unit_price, oi.subtotal, oi.item_status,
                  c.crop_name, o.order_date, o.delivery_method, o.delivery_address, o.delivery_city,
                  o.delivery_date, o.time_slot, o.payment_method, o.payment_status, o.order_status,
                  con.full_name AS consumer_name, con.mobile AS consumer_mobile
           FROM order_items oi
           JOIN crops c ON oi.crop_id = c.crop_id
           JOIN orders o ON oi.order_id = o.order_id
           JOIN consumer con ON o.consumer_id = con.consumer_id
           WHERE c.farmer_id = %s
           ORDER BY o.order_date DESC, oi.item_id DESC""",
        (farmer["farmer_id"],),
    )

    inquiries = query(
        """SELECT i.*, con.full_name AS consumer_name, con.mobile AS consumer_mobile, c.crop_name
           FROM inquiries i
           JOIN consumer con ON i.consumer_id = con.consumer_id
           LEFT JOIN crops c ON i.crop_id = c.crop_id
           WHERE i.farmer_id = %s
           ORDER BY i.created_at DESC""",
        (farmer["farmer_id"],),
    )

    return render_template(
        "24_farmer_orders.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        orders=orders,
        inquiries=inquiries,
        error=error,
        success=success,
    )


@app.route("/farmer/reviews")
def farmer_reviews():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    reviews = query(
        """SELECT r.*, con.full_name AS consumer_name, c.crop_name
           FROM reviews r
           JOIN consumer con ON r.consumer_id = con.consumer_id
           LEFT JOIN crops c ON r.crop_id = c.crop_id
           WHERE r.farmer_id = %s
           ORDER BY r.created_at DESC""",
        (farmer["farmer_id"],),
    )
    total_reviews = len(reviews)
    avg_rating = round(sum(r["rating"] for r in reviews) / total_reviews, 1) if total_reviews else 0.0
    rating_counts = {star: sum(1 for r in reviews if r["rating"] == star) for star in range(5, 0, -1)}
    return render_template(
        "25_farmer_reviews.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        reviews=reviews,
        avg_rating=avg_rating,
        total_reviews=total_reviews,
        rating_counts=rating_counts,
    )


@app.route("/farmer/profile", methods=["GET", "POST"])
def farmer_profile():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    error = success = None

    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "profile":
            f = request.form
            full_name = f.get("full_name", "").strip()
            mobile = f.get("mobile", "").strip()
            state = f.get("state", "").strip()
            district = f.get("district", "").strip()
            pincode = f.get("pincode", "").strip()
            if not full_name or not state or not district:
                error = "Full name, state, and district are required."
            elif not is_valid_mobile(mobile):
                error = "Please enter a valid 10 to 15 digit mobile number."
            elif not is_valid_pincode(pincode):
                error = "Please enter a valid numeric PIN code."
            else:
                try:
                    execute(
                        """UPDATE farmer
                           SET full_name=%s, mobile=%s, farm_name=%s, state=%s, district=%s,
                               village=%s, pincode=%s, farm_location=%s, main_crops=%s
                           WHERE farmer_id=%s""",
                        (
                            full_name,
                            mobile,
                            f.get("farm_name", "").strip(),
                            state,
                            district,
                            f.get("village", "").strip(),
                            pincode,
                            f.get("farm_location", "").strip(),
                            f.get("main_crops", "").strip(),
                            farmer["farmer_id"],
                        ),
                    )
                    farmer = current_farmer()
                    success = "Profile updated successfully."
                except mysql.connector.IntegrityError:
                    error = "That mobile number is already used by another farmer account."
        elif action == "password":
            cur_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not verify_password(farmer["password"], cur_pw):
                error = "Current password is incorrect."
            elif len(new_pw) < 8:
                error = "New password must contain at least 8 characters."
            elif new_pw != confirm_pw:
                error = "New passwords do not match."
            else:
                execute(
                    "UPDATE farmer SET password=%s WHERE farmer_id=%s",
                    (generate_password_hash(new_pw), farmer["farmer_id"]),
                )
                farmer = current_farmer()
                success = "Password changed successfully."

    return render_template(
        "26_farmer_profile.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        error=error,
        success=success,
    )


@app.route("/farmer/notifications", methods=["GET", "POST"])
def farmer_notifications():
    farmer = current_farmer()
    if not farmer:
        return redirect(url_for("farmer_login"))
    if request.method == "POST":
        if request.form.get("action") == "mark_all":
            execute(
                "UPDATE notifications SET is_read=1 WHERE user_role='farmer' AND user_id=%s",
                (farmer["farmer_id"],),
            )
        else:
            nid = parse_int(request.form.get("notification_id"))
            if nid:
                execute(
                    "UPDATE notifications SET is_read=1 WHERE notification_id=%s AND user_role='farmer' AND user_id=%s",
                    (nid, farmer["farmer_id"]),
                )
        return redirect(url_for("farmer_notifications"))

    notifications = query(
        """SELECT * FROM notifications
           WHERE user_role='farmer' AND user_id=%s
           ORDER BY is_read ASC, created_at DESC""",
        (farmer["farmer_id"],),
    )
    return render_template(
        "27_farmer_notifications.html",
        farmer=farmer,
        farmer_initial=user_initial(farmer["full_name"], "F"),
        notifications=notifications,
    )


# ---------------------------------------------------------------------------
# Consumer routes
# ---------------------------------------------------------------------------

@app.route("/consumer/guest")
def consumer_guest():
    cart = session.get("cart", {})
    session.clear()
    session["role"] = "guest"
    if cart:
        session["cart"] = cart
    return redirect(url_for("consumer_home"))


@app.route("/consumer/login", methods=["GET", "POST"])
def consumer_login():
    error = success = None
    next_url = safe_next_url(request.values.get("next"), url_for("consumer_home"))
    market_samples = query(
        """SELECT c.crop_name, c.freshness_type, c.price_per_kg
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.availability='Available' AND c.quantity_kg>0 AND f.status='Approved'
           ORDER BY c.crop_id ASC LIMIT 3"""
    )
    if request.method == "POST":
        if is_rate_limited("consumer_login"):
            return render_template(
                "08_consumer_login.html",
                error="Too many login attempts. Please wait a minute and try again.",
                success=None,
                next_url=next_url,
                market_samples=market_samples,
            ), 429
        identity = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        user = query(
            "SELECT * FROM consumer WHERE LOWER(email)=%s OR mobile=%s",
            (identity.lower(), identity),
            one=True,
        )
        if user and verify_password(user["password"], password):
            saved_cart = session.get("cart", {})
            session.clear()
            session.update(role="consumer", user_id=user["consumer_id"])
            if saved_cart:
                session["cart"] = saved_cart
            return redirect(next_url)
        error = "Invalid email/mobile number or password."
    return render_template(
        "08_consumer_login.html",
        error=error,
        success=success,
        next_url=next_url,
        market_samples=market_samples,
    )


@app.route("/consumer/register", methods=["GET", "POST"])
def consumer_register():
    error = success = None
    form_data = {}
    if request.method == "POST":
        if is_rate_limited("consumer_register"):
            return render_template(
                "09_consumer_register.html",
                error="Too many registration attempts. Please wait a minute and try again.",
                success=None,
                form_data={},
            ), 429
        f = request.form
        form_data = {k: f.get(k, "").strip() for k in f}
        pw = f.get("password", "")
        full_name = f.get("name", "").strip()
        mobile = f.get("mobile", "").strip()
        email = f.get("email", "").strip().lower()
        pincode = f.get("pincode", "").strip()

        if not full_name:
            error = "Full name is required."
        elif not is_valid_mobile(mobile):
            error = "Please enter a valid 10 to 15 digit mobile number."
        elif not is_valid_email(email):
            error = "Please enter a valid email address."
        elif not is_valid_pincode(pincode):
            error = "Please enter a valid numeric PIN code."
        elif pw != f.get("confirm_password"):
            error = "Passwords do not match."
        elif len(pw) < 8:
            error = "Password must contain at least 8 characters."
        else:
            try:
                consumer_id = execute(
                    """INSERT INTO consumer
                       (full_name, mobile, email, password, pincode, state, city, location)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
                    (
                        full_name,
                        mobile,
                        email,
                        generate_password_hash(pw),
                        pincode,
                        f.get("state", "").strip(),
                        f.get("city", "").strip(),
                        f.get("location", "").strip(),
                    ),
                )
                add_notification(
                    "consumer",
                    consumer_id,
                    "Welcome to Local Farmer Market",
                    "Browse fresh local crops directly from verified farmers.",
                    url_for("consumer_categories"),
                )
                success = "Account created successfully. You can now log in."
                form_data = {}
            except mysql.connector.IntegrityError:
                error = "This mobile number or email is already registered."
            except mysql.connector.Error as e:
                app.logger.exception(e)
                error = "Could not create account. Check MySQL and try again."
    return render_template(
        "09_consumer_register.html",
        error=error,
        success=success,
        form_data=form_data,
    )


@app.route("/consumer/logout", methods=["GET", "POST"])
def consumer_logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/consumer/home")
def consumer_home():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()
    is_guest = user is None
    featured = query(
        """SELECT c.*, f.farm_name, f.district, f.state
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.availability='Available' AND c.quantity_kg>0 AND f.status='Approved'
           ORDER BY c.crop_id DESC LIMIT 6"""
    )
    cat_counts = query(
        """SELECT c.category AS name, COUNT(*) AS count
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.availability='Available' AND c.quantity_kg>0 AND f.status='Approved'
           GROUP BY c.category
           ORDER BY c.category"""
    )
    return render_template(
        "10_consumer_home.html",
        consumer=user,
        is_guest=is_guest,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
        featured=featured,
        categories=cat_counts,
    )


@app.route("/consumer/categories")
def consumer_categories():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()
    crop_rows = query(
        """SELECT c.crop_id, c.crop_name, c.category, c.freshness_type,
                  c.price_per_kg, c.quantity_kg, c.photo, f.farm_name, f.district
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.availability='Available' AND c.quantity_kg>0 AND f.status='Approved'
           ORDER BY c.category, c.crop_name, c.price_per_kg"""
    )
    grouped = {}
    for crop in crop_rows:
        grouped.setdefault(crop["category"] or "Other", []).append(crop)
    categories = [{"name": name, "crops": items} for name, items in grouped.items()]
    return render_template(
        "11_consumer_categories.html",
        consumer=user,
        is_guest=user is None,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
        categories=categories,
    )


@app.route("/consumer/search")
def consumer_search():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()
    crop = request.args.get("crop", "tomato").strip() or "tomato"
    listings = query(
        """SELECT c.*, f.farm_name, f.full_name, f.state, f.district
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.crop_name LIKE %s
             AND c.availability='Available'
             AND c.quantity_kg>0
             AND f.status='Approved'
           ORDER BY c.price_per_kg""",
        ("%" + crop + "%",),
    )
    display = []
    for x in listings:
        display.append(
            {
                "crop_id": x["crop_id"],
                "crop_name": x["crop_name"],
                "farmer_id": x["farmer_id"],
                "type": x["freshness_type"] or "Fresh",
                "harvest": str(x["harvest_date"] or ""),
                "farmer": x["farm_name"] or x["full_name"],
                "distance": f"{x['district']}, {x['state']}",
                "price": x["price_per_kg"],
                "quantity_kg": x["quantity_kg"],
                "photo": x["photo"],
            }
        )
    first = listings[0] if listings else None
    insight_row = query(
        """SELECT lowest_price, average_price, highest_price
           FROM market_prices
           WHERE crop_name LIKE %s
           ORDER BY price_date DESC LIMIT 1""",
        ("%" + crop + "%",),
        one=True,
    )
    insight = (
        {
            "lowest": insight_row["lowest_price"],
            "average": insight_row["average_price"],
            "highest": insight_row["highest_price"],
            "current": first["price_per_kg"] if first else insight_row["average_price"],
        }
        if insight_row
        else None
    )
    chart_points, chart_coordinates, days = build_price_chart(crop)
    return render_template(
        "12_crop_search.html",
        consumer=user,
        is_guest=user is None,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
        crop=crop,
        location=f"{first['district']}, {first['state']}" if first else "your area",
        listings=display,
        insight=insight,
        chart_points=chart_points,
        chart_coordinates=chart_coordinates,
        days=days,
    )


@app.route("/consumer/local-prices")
def consumer_local_prices():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()

    states_rows = query(
        """SELECT DISTINCT state FROM market_prices
           UNION
           SELECT DISTINCT state FROM farmer WHERE status='Approved'
           ORDER BY state"""
    )
    states = [r["state"] for r in states_rows if r["state"]] or ["Kerala"]

    state = request.args.get("state") or (user.get("state") if user else None) or states[0]
    if state not in states:
        states.append(state)

    district_rows = query(
        "SELECT DISTINCT district FROM market_prices WHERE state=%s ORDER BY district",
        (state,),
    )
    districts = [r["district"] for r in district_rows if r["district"]]
    user_district = user.get("city") if user else None
    district = request.args.get("district") or user_district or (districts[0] if districts else "")

    crops_rows = query("SELECT DISTINCT crop_name FROM market_prices ORDER BY crop_name")
    crops_list = [r["crop_name"] for r in crops_rows if r["crop_name"]] or ["Tomato"]
    selected_crop = request.args.get("crop") or ("Tomato" if "Tomato" in crops_list else crops_list[0])

    rows = query(
        """SELECT crop_name, lowest_price, average_price, highest_price, price_date
           FROM market_prices
           WHERE state=%s AND district=%s
             AND price_date = (
                 SELECT MAX(m2.price_date)
                 FROM market_prices m2
                 WHERE m2.crop_name = market_prices.crop_name
                   AND m2.state = market_prices.state
                   AND m2.district = market_prices.district
             )
           ORDER BY crop_name""",
        (state, district),
    )

    prices = []
    for r in rows:
        hist = query(
            """SELECT average_price, price_date
               FROM market_prices
               WHERE crop_name=%s AND state=%s AND district=%s
               ORDER BY price_date DESC LIMIT 7""",
            (r["crop_name"], state, district),
        )
        change = 0.0
        trend = "—"
        if len(hist) >= 2 and Decimal(str(hist[-1]["average_price"])) > 0:
            latest_avg = Decimal(str(hist[0]["average_price"]))
            prev_avg = Decimal(str(hist[-1]["average_price"]))
            pct = ((latest_avg - prev_avg) / prev_avg) * Decimal("100")
            change = round(float(pct), 1)
            trend = "up" if change > 0 else ("down" if change < 0 else "flat")

        spark_vals = [float(h["average_price"]) for h in reversed(hist)]
        spark_points = ""
        if spark_vals:
            s_min, s_max = min(spark_vals), max(spark_vals)
            s_span = (s_max - s_min) or 1.0
            n = len(spark_vals)
            spark_points = " ".join(
                f"{round(4 + (52 * i / (n - 1)) if n > 1 else 30, 1)},"
                f"{round(18 - ((v - s_min) / s_span) * 14, 1)}"
                for i, v in enumerate(spark_vals)
            )
        prices.append(
            {
                "name": r["crop_name"],
                "lowest": r["lowest_price"],
                "average": r["average_price"],
                "highest": r["highest_price"],
                "change": change,
                "trend": trend,
                "sparkline_points": spark_points,
            }
        )

    dist_rows = query(
        """SELECT district, AVG(average_price) AS average_price
           FROM market_prices
           WHERE crop_name=%s AND state=%s
           GROUP BY district
           ORDER BY district""",
        (selected_crop, state),
    )
    max_dist_price = max((float(r["average_price"] or 0) for r in dist_rows), default=0.0) or 1.0
    district_prices = [
        {
            "name": r["district"],
            "price": round(float(r["average_price"]), 2),
            "width": min(100, max(8, int((float(r["average_price"] or 0) / max_dist_price) * 100))),
        }
        for r in dist_rows
    ]

    cheapest = min(prices, key=lambda x: float(x["average"]), default=None)
    biggest_rise = max(prices, key=lambda x: x["change"], default=None)
    summary = {
        "tracked": len(prices),
        "cheapest": f"{cheapest['name']} ₹{cheapest['average']}/kg" if cheapest else "—",
        "biggest_rise": (
            f"{biggest_rise['name']} ({biggest_rise['change']:+.1f}%)"
            if biggest_rise and biggest_rise["change"] != 0
            else "No weekly change yet"
        ),
    }

    return render_template(
        "13_local_prices.html",
        consumer=user,
        is_guest=user is None,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
        selected_state=state,
        selected_district=district,
        selected_crop=selected_crop,
        states=states,
        districts=districts,
        crops_list=crops_list,
        crop_prices=prices,
        district_prices=district_prices,
        summary=summary,
    )


@app.route("/consumer/cart")
def consumer_cart():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()
    items = cart_data()
    subtotal, discount, fee, total = totals(items)
    error = session.pop("cart_error", None)

    nearby_farmers = []
    if user and user.get("state"):
        nearby_farmers = query(
            """SELECT f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district, f.state,
                      MIN(c.price_per_kg) AS min_price,
                      GROUP_CONCAT(DISTINCT c.crop_name SEPARATOR ', ') AS crops_summary
               FROM farmer f
               JOIN crops c ON c.farmer_id = f.farmer_id
               WHERE f.status='Approved' AND c.availability='Available' AND c.quantity_kg>0
                 AND f.state=%s
               GROUP BY f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district, f.state
               ORDER BY (f.district = %s) DESC, f.farmer_id ASC
               LIMIT 4""",
            (user["state"], user.get("city") or ""),
        )
    else:
        nearby_farmers = query(
            """SELECT f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district, f.state,
                      MIN(c.price_per_kg) AS min_price,
                      GROUP_CONCAT(DISTINCT c.crop_name SEPARATOR ', ') AS crops_summary
               FROM farmer f
               JOIN crops c ON c.farmer_id = f.farmer_id
               WHERE f.status='Approved' AND c.availability='Available' AND c.quantity_kg>0
               GROUP BY f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district, f.state
               ORDER BY f.farmer_id ASC
               LIMIT 4"""
        )

    return render_template(
        "14_my_cart.html",
        consumer=user,
        is_guest=user is None,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
        cart_items=items,
        subtotal=subtotal,
        discount=discount,
        final_amount=total,
        nearby_farmers=nearby_farmers,
        error=error,
    )


@app.route("/consumer/cart/add", methods=["POST"])
def add_to_cart():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    raw_id = request.form.get("crop_id") or request.form.get("crop")
    crop_id = parse_int(raw_id)
    if not crop_id:
        session["cart_error"] = "Invalid crop selection."
        return redirect(url_for("consumer_categories"))

    add_qty = parse_decimal(request.form.get("quantity"), Decimal("1"))
    if add_qty is None or add_qty <= 0:
        add_qty = Decimal("1")

    stock = query(
        """SELECT c.quantity_kg, c.availability
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE c.crop_id=%s AND f.status='Approved'""",
        (crop_id,),
        one=True,
    )
    if not stock or stock["availability"] != "Available" or Decimal(str(stock["quantity_kg"])) <= 0:
        session["cart_error"] = "This crop is currently out of stock or unavailable."
        return redirect(url_for("consumer_categories"))

    max_stock = Decimal(str(stock["quantity_kg"]))
    cart = session.get("cart", {})
    if not isinstance(cart, dict):
        cart = {}
    key = str(crop_id)
    current_qty = parse_decimal(cart.get(key), Decimal("0"))
    new_qty = min(current_qty + add_qty, max_stock)
    if new_qty <= 0:
        session["cart_error"] = "Not enough stock remaining."
        return redirect(url_for("consumer_categories"))
    cart[key] = format_qty(new_qty)
    session["cart"] = cart
    return redirect(url_for("consumer_cart"))


@app.route("/consumer/cart/update", methods=["POST"])
def update_cart():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    cart = session.get("cart", {})
    if not isinstance(cart, dict):
        cart = {}
    key = str(request.form.get("item_key") or request.form.get("key") or "")
    action = request.form.get("action")

    if action == "clear":
        cart.clear()
    elif key in cart:
        if action == "remove":
            cart.pop(key, None)
        else:
            crop_id = parse_int(key)
            stock = (
                query(
                    """SELECT c.quantity_kg, c.availability
                       FROM crops c
                       JOIN farmer f ON c.farmer_id = f.farmer_id
                       WHERE c.crop_id=%s AND f.status='Approved'""",
                    (crop_id,),
                    one=True,
                )
                if crop_id
                else None
            )
            if not stock or stock["availability"] != "Available" or Decimal(str(stock["quantity_kg"])) <= 0:
                cart.pop(key, None)
                session["cart_error"] = "Item removed because it is no longer available."
            else:
                max_stock = Decimal(str(stock["quantity_kg"]))
                current_qty = parse_decimal(cart.get(key), Decimal("1"))
                if action == "increase":
                    if current_qty + Decimal("1") <= max_stock:
                        cart[key] = format_qty(current_qty + Decimal("1"))
                    else:
                        cart[key] = format_qty(max_stock)
                        session["cart_error"] = f"Maximum available stock is {format_qty(max_stock)} kg."
                elif action == "decrease":
                    new_qty = current_qty - Decimal("1")
                    if new_qty <= 0:
                        cart.pop(key, None)
                    else:
                        cart[key] = format_qty(new_qty)
                else:
                    qty = parse_decimal(request.form.get("quantity"), current_qty)
                    if qty <= 0:
                        cart.pop(key, None)
                    elif qty > max_stock:
                        cart[key] = format_qty(max_stock)
                        session["cart_error"] = f"Quantity adjusted to available stock ({format_qty(max_stock)} kg)."
                    else:
                        cart[key] = format_qty(qty)

    session["cart"] = cart
    return redirect(url_for("consumer_cart"))


@app.route("/consumer/delivery", methods=["GET", "POST"])
def consumer_delivery():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_delivery")))
    items = cart_data()
    if not items:
        return redirect(url_for("consumer_cart"))

    default_data = {
        "method": "home",
        "name": user.get("full_name") or "",
        "mobile": user.get("mobile") or "",
        "address": user.get("location") or "",
        "city": user.get("city") or "",
        "pincode": user.get("pincode") or "",
        "date": "Tomorrow",
        "time_slot": "7 AM to 10 AM",
    }
    data = session.get("delivery_data") or default_data
    error = None

    pickup_farms = []
    seen_farms = set()
    for it in items:
        fname = it.get("farm_name") or it.get("full_name")
        if fname and fname not in seen_farms:
            seen_farms.add(fname)
            pickup_farms.append(f"{fname} ({it.get('district', '')})")

    if request.method == "POST":
        f = request.form
        method = f.get("delivery_method", "home")
        if method not in ("home", "pickup"):
            method = "home"
        name = f.get("name", "").strip()
        mobile = f.get("mobile", "").strip()
        address = f.get("address", "").strip()
        city = f.get("city", "").strip()
        pincode = f.get("pincode", "").strip()
        del_date = f.get("date", "Tomorrow").strip() or "Tomorrow"
        time_slot = f.get("time_slot", "7 AM to 10 AM").strip() or "7 AM to 10 AM"

        data = {
            "method": method,
            "name": name,
            "mobile": mobile,
            "address": address,
            "city": city,
            "pincode": pincode,
            "date": del_date,
            "time_slot": time_slot,
        }

        if not name:
            error = "Receiver name is required."
        elif not is_valid_mobile(mobile):
            error = "Please enter a valid 10 to 15 digit mobile number."
        elif method == "home" and (not address or not city or not is_valid_pincode(pincode) or not pincode):
            error = "Please provide a complete delivery address, city, and valid PIN code."
        else:
            session["delivery_data"] = data
            return redirect(url_for("consumer_payment"))

    fee = 30 if data.get("method") == "home" else 0
    sub, disc, delivery, total = totals(items, fee)
    return render_template(
        "15_delivery_details.html",
        consumer=user,
        delivery_data=data,
        cart_items=items,
        subtotal=sub,
        discount=disc,
        delivery_fee=delivery,
        total=total,
        pickup_farms=pickup_farms,
        error=error,
    )


@app.route("/consumer/payment", methods=["GET", "POST"])
def consumer_payment():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_payment")))
    items = cart_data()
    data = session.get("delivery_data")
    if not items or not data:
        return redirect(url_for("consumer_cart"))

    fee = 30 if data.get("method") == "home" else 0
    sub, disc, delivery, total = totals(items, fee)
    error = None

    delivery_label_date = data.get("date", "Tomorrow")
    days_ahead = 2 if delivery_label_date.lower().startswith("day after") else 1
    scheduled_date = date.today() + timedelta(days=days_ahead)

    if request.method == "POST":
        method = request.form.get("payment_method", "COD").strip()
        upi_id = request.form.get("upi_id", "").strip()

        if method not in VALID_PAYMENT_METHODS:
            error = "Please choose a valid payment method."
        elif method == "UPI" and (not upi_id or "@" not in upi_id):
            error = "Please enter a valid UPI ID (for example: name@upi)."
        else:
            con = get_db()
            cur = con.cursor()
            try:
                cur.execute(
                    """INSERT INTO orders
                       (consumer_id, delivery_method, delivery_address, delivery_city, pincode,
                        delivery_date, time_slot, payment_method, payment_status,
                        subtotal, discount, delivery_charge, total_amount, order_status)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'Placed')""",
                    (
                        user["consumer_id"],
                        "Home delivery" if data.get("method") == "home" else "Pickup",
                        data.get("address") or "Farm pickup",
                        data.get("city") or user.get("city") or "",
                        data.get("pincode") or user.get("pincode") or "",
                        scheduled_date,
                        data.get("time_slot"),
                        method,
                        "Paid" if method in ("UPI", "Card") else "Pending",
                        sub,
                        disc,
                        delivery,
                        total,
                    ),
                )
                order_id = cur.lastrowid
                notified_farmers = set()
                for item in items:
                    cur.execute(
                        """SELECT c.quantity_kg, c.availability, f.status
                           FROM crops c
                           JOIN farmer f ON c.farmer_id = f.farmer_id
                           WHERE c.crop_id=%s FOR UPDATE""",
                        (item["crop_id"],),
                    )
                    stock_row = cur.fetchone()
                    req_qty = Decimal(str(item["quantity"]))
                    if (
                        not stock_row
                        or stock_row[2] != "Approved"
                        or stock_row[1] != "Available"
                        or Decimal(str(stock_row[0])) < req_qty
                    ):
                        raise ValueError(f"Not enough stock for {item['name']}. Please update your cart.")

                    amount = (Decimal(str(item["price_per_kg"])) * req_qty).quantize(Decimal("0.01"))
                    cur.execute(
                        """INSERT INTO order_items
                           (order_id, crop_id, quantity_kg, unit_price, subtotal, item_status)
                           VALUES (%s,%s,%s,%s,%s,'Placed')""",
                        (order_id, item["crop_id"], req_qty, item["price_per_kg"], amount),
                    )
                    cur.execute(
                        """UPDATE crops
                           SET quantity_kg = quantity_kg - %s,
                               availability = IF(quantity_kg - %s <= 0, 'Out of stock', availability)
                           WHERE crop_id = %s""",
                        (req_qty, req_qty, item["crop_id"]),
                    )
                    notified_farmers.add(item["farmer_id"])

                con.commit()

                for fid in notified_farmers:
                    add_notification(
                        "farmer",
                        fid,
                        f"New order #LM-{order_id}",
                        f"{user['full_name']} placed an order for ₹{total}.",
                        url_for("farmer_orders"),
                    )
                add_notification(
                    "consumer",
                    user["consumer_id"],
                    f"Order #LM-{order_id} placed",
                    f"Your order of ₹{total} has been placed.",
                    url_for("consumer_order_detail", order_id=order_id),
                )

                session["last_order_id"] = order_id
                session.pop("cart", None)
                session.pop("delivery_data", None)
                return redirect(url_for("consumer_confirmation"))
            except ValueError as e:
                con.rollback()
                error = str(e)
            except mysql.connector.Error as e:
                con.rollback()
                app.logger.exception(e)
                error = "Unable to place order. Please try again."
            finally:
                cur.close()

    total_qty = sum((Decimal(str(i["quantity"])) for i in items), Decimal("0"))
    return render_template(
        "16_payment.html",
        consumer=user,
        error=error,
        payment_method=request.form.get("payment_method", "UPI"),
        upi_id=request.form.get("upi_id", ""),
        total_quantity=format_qty(total_qty),
        subtotal=sub,
        discount=disc,
        delivery_label=data.get("method", "home"),
        delivery_fee=delivery,
        total=total,
        delivery_location=data.get("city", ""),
        delivery_date=delivery_label_date,
        delivery_time=data.get("time_slot"),
    )


@app.route("/consumer/confirmation")
def consumer_confirmation():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login"))
    order_id = session.get("last_order_id")
    if not order_id:
        return redirect(url_for("consumer_orders"))

    order = query(
        "SELECT * FROM orders WHERE order_id=%s AND consumer_id=%s",
        (order_id, user["consumer_id"]),
        one=True,
    )
    if not order:
        return redirect(url_for("consumer_orders"))

    items = query(
        """SELECT oi.*, c.crop_name AS name, oi.quantity_kg AS quantity, oi.subtotal AS amount,
                  f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district
           FROM order_items oi
           JOIN crops c ON oi.crop_id = c.crop_id
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE oi.order_id = %s""",
        (order_id,),
    )
    farmers = []
    seen = set()
    for it in items:
        if it["farmer_id"] not in seen:
            seen.add(it["farmer_id"])
            farmers.append(
                {
                    "farmer_id": it["farmer_id"],
                    "farm_name": it["farm_name"] or it["full_name"],
                    "full_name": it["full_name"],
                    "mobile": it["mobile"],
                    "district": it["district"],
                }
            )

    return render_template(
        "17_order_confirmation.html",
        consumer=user,
        order_id=order["order_id"],
        order_items=items,
        discount=order["discount"],
        delivery_fee=order["delivery_charge"],
        payment_label=order["payment_method"],
        total=order["total_amount"],
        delivery_date=order["delivery_date"].strftime("%d %b %Y") if order.get("delivery_date") else "Tomorrow",
        delivery_time=order.get("time_slot") or "7 AM to 10 AM",
        order_time=order["order_date"].strftime("%I:%M %p") if order.get("order_date") else "",
        order_status=order["order_status"],
        farmers=farmers,
        timeline_steps=build_timeline_steps(order["order_status"]),
    )


@app.route("/consumer/orders")
def consumer_orders():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_orders")))
    orders = query(
        """SELECT o.*,
                  COUNT(oi.item_id) AS item_count,
                  GROUP_CONCAT(CONCAT(c.crop_name, ' (', oi.quantity_kg, ' kg)') SEPARATOR ', ') AS items_summary
           FROM orders o
           LEFT JOIN order_items oi ON oi.order_id = o.order_id
           LEFT JOIN crops c ON oi.crop_id = c.crop_id
           WHERE o.consumer_id = %s
           GROUP BY o.order_id
           ORDER BY o.order_date DESC""",
        (user["consumer_id"],),
    )
    return render_template(
        "28_consumer_orders.html",
        consumer=user,
        consumer_initial=user_initial(user["full_name"], "C"),
        orders=orders,
    )


@app.route("/consumer/orders/<int:order_id>", methods=["GET", "POST"])
def consumer_order_detail(order_id):
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_order_detail", order_id=order_id)))

    order = query(
        "SELECT * FROM orders WHERE order_id=%s AND consumer_id=%s",
        (order_id, user["consumer_id"]),
        one=True,
    )
    if not order:
        return redirect(url_for("consumer_orders"))

    error = session.pop("order_detail_error", None)
    success = session.pop("order_detail_success", None)

    if request.method == "POST" and request.form.get("action") == "cancel":
        if order["order_status"] != "Placed":
            error = "Only orders with status 'Placed' can be cancelled."
        else:
            con = get_db()
            cur = con.cursor(dictionary=True)
            try:
                cur.execute(
                    """SELECT oi.item_id, oi.crop_id, oi.quantity_kg, c.farmer_id
                       FROM order_items oi
                       JOIN crops c ON oi.crop_id = c.crop_id
                       WHERE oi.order_id = %s FOR UPDATE""",
                    (order_id,),
                )
                order_items = cur.fetchall()
                farmers_to_notify = set()
                for it in order_items:
                    cur.execute(
                        "UPDATE crops SET quantity_kg = quantity_kg + %s, availability='Available' WHERE crop_id=%s",
                        (it["quantity_kg"], it["crop_id"]),
                    )
                    farmers_to_notify.add(it["farmer_id"])
                cur.execute("UPDATE order_items SET item_status='Cancelled' WHERE order_id=%s", (order_id,))
                cur.execute("UPDATE orders SET order_status='Cancelled' WHERE order_id=%s", (order_id,))
                con.commit()
                for fid in farmers_to_notify:
                    add_notification(
                        "farmer",
                        fid,
                        f"Order #LM-{order_id} cancelled",
                        f"Consumer {user['full_name']} cancelled order #LM-{order_id}.",
                        url_for("farmer_orders"),
                    )
                order = query(
                    "SELECT * FROM orders WHERE order_id=%s AND consumer_id=%s",
                    (order_id, user["consumer_id"]),
                    one=True,
                )
                success = "Order cancelled and stock restored."
            except mysql.connector.Error as e:
                con.rollback()
                app.logger.exception(e)
                error = "Could not cancel order."
            finally:
                cur.close()

    items = query(
        """SELECT oi.*, c.crop_name, c.crop_id, c.photo,
                  f.farmer_id, f.farm_name, f.full_name, f.mobile, f.district
           FROM order_items oi
           JOIN crops c ON oi.crop_id = c.crop_id
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE oi.order_id = %s""",
        (order_id,),
    )
    farmers = []
    seen = set()
    for it in items:
        if it["farmer_id"] not in seen:
            seen.add(it["farmer_id"])
            farmers.append(
                {
                    "farmer_id": it["farmer_id"],
                    "farm_name": it["farm_name"] or it["full_name"],
                    "full_name": it["full_name"],
                    "mobile": it["mobile"],
                    "district": it["district"],
                }
            )
    existing_review = query(
        "SELECT * FROM reviews WHERE order_id=%s AND consumer_id=%s",
        (order_id, user["consumer_id"]),
        one=True,
    )
    return render_template(
        "29_consumer_order_detail.html",
        consumer=user,
        consumer_initial=user_initial(user["full_name"], "C"),
        order=order,
        items=items,
        farmers=farmers,
        timeline_steps=build_timeline_steps(order["order_status"]),
        existing_review=existing_review,
        error=error,
        success=success,
    )


@app.route("/consumer/profile", methods=["GET", "POST"])
def consumer_profile():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_profile")))
    error = success = None

    if request.method == "POST":
        action = request.form.get("action", "profile")
        if action == "profile":
            f = request.form
            full_name = f.get("full_name", "").strip()
            mobile = f.get("mobile", "").strip()
            pincode = f.get("pincode", "").strip()
            if not full_name:
                error = "Full name is required."
            elif not is_valid_mobile(mobile):
                error = "Please enter a valid 10 to 15 digit mobile number."
            elif not is_valid_pincode(pincode):
                error = "Please enter a valid numeric PIN code."
            else:
                try:
                    execute(
                        """UPDATE consumer
                           SET full_name=%s, mobile=%s, state=%s, city=%s, pincode=%s, location=%s
                           WHERE consumer_id=%s""",
                        (
                            full_name,
                            mobile,
                            f.get("state", "").strip(),
                            f.get("city", "").strip(),
                            pincode,
                            f.get("location", "").strip(),
                            user["consumer_id"],
                        ),
                    )
                    user = current_consumer()
                    success = "Profile updated successfully."
                except mysql.connector.IntegrityError:
                    error = "That mobile number is already registered to another consumer."
        elif action == "password":
            cur_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not verify_password(user["password"], cur_pw):
                error = "Current password is incorrect."
            elif len(new_pw) < 8:
                error = "New password must contain at least 8 characters."
            elif new_pw != confirm_pw:
                error = "New passwords do not match."
            else:
                execute(
                    "UPDATE consumer SET password=%s WHERE consumer_id=%s",
                    (generate_password_hash(new_pw), user["consumer_id"]),
                )
                user = current_consumer()
                success = "Password changed successfully."

    return render_template(
        "30_consumer_profile.html",
        consumer=user,
        consumer_initial=user_initial(user["full_name"], "C"),
        error=error,
        success=success,
    )


@app.route("/consumer/help")
def consumer_help():
    if not is_consumer_or_guest():
        return redirect(url_for("consumer_login"))
    user = current_consumer()
    return render_template(
        "31_consumer_help.html",
        consumer=user,
        is_guest=user is None,
        consumer_initial=user_initial(user["full_name"], "G") if user else "G",
    )


@app.route("/consumer/notifications", methods=["GET", "POST"])
def consumer_notifications():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login", next=url_for("consumer_notifications")))
    if request.method == "POST":
        if request.form.get("action") == "mark_all":
            execute(
                "UPDATE notifications SET is_read=1 WHERE user_role='consumer' AND user_id=%s",
                (user["consumer_id"],),
            )
        else:
            nid = parse_int(request.form.get("notification_id"))
            if nid:
                execute(
                    "UPDATE notifications SET is_read=1 WHERE notification_id=%s AND user_role='consumer' AND user_id=%s",
                    (nid, user["consumer_id"]),
                )
        return redirect(url_for("consumer_notifications"))

    notifications = query(
        """SELECT * FROM notifications
           WHERE user_role='consumer' AND user_id=%s
           ORDER BY is_read ASC, created_at DESC""",
        (user["consumer_id"],),
    )
    return render_template(
        "32_consumer_notifications.html",
        consumer=user,
        consumer_initial=user_initial(user["full_name"], "C"),
        notifications=notifications,
    )


@app.route("/consumer/inquiry", methods=["POST"])
def consumer_inquiry():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login"))
    farmer_id = parse_int(request.form.get("farmer_id"))
    crop_id = parse_int(request.form.get("crop_id"))
    message = request.form.get("message", "").strip()
    next_url = safe_next_url(request.form.get("next"), url_for("consumer_cart"))

    if farmer_id and message:
        farmer = query("SELECT farmer_id FROM farmer WHERE farmer_id=%s AND status='Approved'", (farmer_id,), one=True)
        if farmer:
            execute(
                "INSERT INTO inquiries (farmer_id, consumer_id, crop_id, message, status) VALUES (%s,%s,%s,%s,'Open')",
                (farmer_id, user["consumer_id"], crop_id, message),
            )
            add_notification(
                "farmer",
                farmer_id,
                "New customer inquiry",
                f"{user['full_name']}: {message[:120]}",
                url_for("farmer_orders"),
            )
    return redirect(next_url)


@app.route("/consumer/report", methods=["POST"])
def consumer_report():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login"))
    crop_id = parse_int(request.form.get("crop_id"))
    reason = request.form.get("reason", "").strip() or "Quality or pricing concern"
    next_url = safe_next_url(request.form.get("next"), url_for("consumer_categories"))

    if crop_id:
        crop = query("SELECT crop_id, crop_name FROM crops WHERE crop_id=%s", (crop_id,), one=True)
        if crop:
            execute(
                "INSERT INTO listing_reports (crop_id, consumer_id, reason, status) VALUES (%s,%s,%s,'Pending')",
                (crop_id, user["consumer_id"], reason[:255]),
            )
            notify_admins(
                "Listing reported",
                f"{crop['crop_name']} flagged: {reason[:100]}",
                url_for("admin_reports"),
            )
    return redirect(next_url)


@app.route("/consumer/review", methods=["POST"])
def consumer_review():
    user = current_consumer()
    if not user:
        return redirect(url_for("consumer_login"))
    order_id = parse_int(request.form.get("order_id"))
    farmer_id = parse_int(request.form.get("farmer_id"))
    crop_id = parse_int(request.form.get("crop_id"))
    rating = parse_int(request.form.get("rating"))
    comment = request.form.get("comment", "").strip()

    if not order_id:
        return redirect(url_for("consumer_orders"))

    order = query(
        "SELECT order_id, order_status FROM orders WHERE order_id=%s AND consumer_id=%s",
        (order_id, user["consumer_id"]),
        one=True,
    )
    if not order:
        return redirect(url_for("consumer_orders"))
    if order["order_status"] != "Delivered":
        session["order_detail_error"] = "You can review an order once it has been delivered."
        return redirect(url_for("consumer_order_detail", order_id=order_id))
    if not rating or rating < 1 or rating > 5:
        session["order_detail_error"] = "Please select a rating between 1 and 5 stars."
        return redirect(url_for("consumer_order_detail", order_id=order_id))

    if not farmer_id:
        first_item = query(
            """SELECT c.farmer_id, c.crop_id
               FROM order_items oi
               JOIN crops c ON oi.crop_id = c.crop_id
               WHERE oi.order_id = %s LIMIT 1""",
            (order_id,),
            one=True,
        )
        if first_item:
            farmer_id = first_item["farmer_id"]
            crop_id = crop_id or first_item["crop_id"]

    if not farmer_id:
        session["order_detail_error"] = "Could not identify the farmer for this review."
        return redirect(url_for("consumer_order_detail", order_id=order_id))

    try:
        execute(
            """INSERT INTO reviews (order_id, consumer_id, farmer_id, crop_id, rating, comment)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (order_id, user["consumer_id"], farmer_id, crop_id, rating, comment),
        )
        add_notification(
            "farmer",
            farmer_id,
            f"New {rating}-star review",
            f"{user['full_name']} rated order #LM-{order_id}.",
            url_for("farmer_reviews"),
        )
        session["order_detail_success"] = "Thank you for reviewing your order!"
    except mysql.connector.IntegrityError:
        session["order_detail_error"] = "You have already submitted a review for this order."

    return redirect(url_for("consumer_order_detail", order_id=order_id))


# ---------------------------------------------------------------------------
# Admin routes
# ---------------------------------------------------------------------------

@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = success = None
    email = ""
    if request.method == "POST":
        if is_rate_limited("admin_login"):
            return render_template(
                "18_admin_login.html",
                error="Too many login attempts. Please wait a minute and try again.",
                success=None,
                email=email,
            ), 429
        email = request.form.get("admin_email", "").strip().lower()
        admin = query("SELECT * FROM admin WHERE LOWER(email)=%s", (email,), one=True)
        if admin and verify_password(admin["password"], request.form.get("admin_password", "")):
            session.clear()
            session.update(role="admin", user_id=admin["admin_id"])
            return redirect(url_for("admin_dashboard"))
        error = "Invalid administrator email or password."
    return render_template("18_admin_login.html", error=error, success=success, email=email)


@app.route("/admin/logout", methods=["GET", "POST"])
def admin_logout():
    session.clear()
    return redirect(url_for("home"))


def admin_7day_chart():
    today = date.today()
    start_day = today - timedelta(days=6)
    rows = query(
        """SELECT DATE(order_date) AS d, COUNT(*) AS cnt
           FROM orders
           WHERE DATE(order_date) >= %s
           GROUP BY DATE(order_date)""",
        (start_day,),
    )
    counts = {r["d"]: int(r["cnt"]) for r in rows}
    series = []
    max_cnt = max(counts.values(), default=0) or 1
    for offset in range(7):
        day = start_day + timedelta(days=offset)
        cnt = counts.get(day, 0)
        series.append(
            {
                "label": day.strftime("%a"),
                "date": day.strftime("%d %b"),
                "count": cnt,
                "height_pct": max(8, int((cnt / max_cnt) * 100)) if cnt > 0 else 4,
            }
        )
    return series


@app.route("/admin/dashboard")
def admin_dashboard():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    stats = {
        "farmers": query("SELECT COUNT(*) n FROM farmer", one=True)["n"],
        "consumers": query("SELECT COUNT(*) n FROM consumer", one=True)["n"],
        "listings": query("SELECT COUNT(*) n FROM crops WHERE availability='Available'", one=True)["n"],
        "orders": query("SELECT COUNT(*) n FROM orders WHERE DATE(order_date)=CURDATE()", one=True)["n"],
        "pending": query("SELECT COUNT(*) n FROM farmer WHERE status='Pending'", one=True)["n"],
        "open_reports": query("SELECT COUNT(*) n FROM listing_reports WHERE status='Pending'", one=True)["n"],
    }
    pending = query(
        "SELECT farmer_id, full_name, state, district, main_crops FROM farmer WHERE status='Pending' ORDER BY farmer_id DESC LIMIT 5"
    )
    reported = query(
        """SELECT lr.report_id, lr.reason, lr.status, lr.created_at,
                  c.crop_id, c.crop_name, c.price_per_kg, f.full_name AS farmer_name
           FROM listing_reports lr
           JOIN crops c ON lr.crop_id = c.crop_id
           JOIN farmer f ON c.farmer_id = f.farmer_id
           WHERE lr.status = 'Pending'
           ORDER BY lr.created_at DESC
           LIMIT 5"""
    )
    return render_template(
        "19_admin_dashboard.html",
        stats=stats,
        pending_farmers=pending,
        reported_listings=reported,
        chart_values=admin_7day_chart(),
    )


@app.route("/admin/farmers-users", methods=["GET", "POST"])
def admin_farmers_users():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    if request.method == "POST":
        fid = parse_int(request.form.get("farmer_id"))
        status = request.form.get("status", "").strip()
        if fid and status in VALID_FARMER_STATUSES:
            execute("UPDATE farmer SET status=%s WHERE farmer_id=%s", (status, fid))
            add_notification(
                "farmer",
                fid,
                f"Account status: {status}",
                f"An administrator updated your account status to {status}.",
                url_for("farmer_dashboard" if status == "Approved" else "farmer_login"),
            )
        return redirect(url_for("admin_farmers_users", tab=request.args.get("tab", "Pending")))

    farmers = query(
        "SELECT farmer_id, full_name, mobile, email, state, district, main_crops, status, id_proof FROM farmer ORDER BY farmer_id DESC"
    )
    for f in farmers:
        proof = f.get("id_proof") or ""
        clean = secure_filename(proof)
        f["id_proof_exists"] = bool(clean and clean == proof and os.path.isfile(os.path.join(ID_UPLOAD_FOLDER, clean)))

    consumers = query(
        "SELECT consumer_id, full_name, mobile, state, city, email FROM consumer ORDER BY consumer_id DESC"
    )
    active_tab = request.args.get("tab", "Pending")
    search_query = request.args.get("q", "").strip()
    return render_template(
        "20_admin_farmers_users.html",
        farmers=farmers,
        consumers=consumers,
        active_tab=active_tab,
        search_query=search_query,
    )


def _upsert_market_price(form_or_row, source="Admin entered"):
    crop_name = (form_or_row.get("crop_name") or "").strip()
    state = (form_or_row.get("state") or "").strip()
    district = (form_or_row.get("district") or "").strip()
    low = parse_decimal(form_or_row.get("lowest_price"))
    avg = parse_decimal(form_or_row.get("average_price"))
    high = parse_decimal(form_or_row.get("highest_price"))
    price_date = form_or_row.get("price_date") or date.today()

    if not crop_name or not state or not district:
        raise ValueError("Crop name, state, and district are required.")
    if low is None or avg is None or high is None:
        raise ValueError("Lowest, average, and highest prices must be valid numbers.")
    if low <= 0 or avg <= 0 or high <= 0:
        raise ValueError("Prices must be greater than 0.")
    if not (low <= avg <= high):
        raise ValueError("Prices must satisfy Lowest <= Average <= Highest.")

    execute(
        """INSERT INTO market_prices
           (crop_name, state, district, price_date, lowest_price, average_price, highest_price, source)
           VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
           ON DUPLICATE KEY UPDATE
               lowest_price = VALUES(lowest_price),
               average_price = VALUES(average_price),
               highest_price = VALUES(highest_price),
               source = VALUES(source)""",
        (crop_name, state, district, price_date, low, avg, high, source),
    )


@app.route("/admin/crops-prices", methods=["GET", "POST"])
def admin_crops_prices():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    error = session.pop("admin_cp_error", None)
    success = session.pop("admin_cp_success", None)

    if request.method == "POST":
        f = request.form
        action = f.get("action")
        if action == "price":
            try:
                _upsert_market_price(f)
                session["admin_cp_success"] = f"Saved market price for {f.get('crop_name', '').strip()}."
                return redirect(url_for("admin_crops_prices"))
            except ValueError as e:
                error = str(e)
            except mysql.connector.Error as e:
                app.logger.warning("admin price save error: %s", e)
                error = "Could not save market price."
        elif action == "listing":
            cid = parse_int(f.get("crop_id"))
            avail = f.get("availability", "").strip()
            if not cid or avail not in VALID_AVAILABILITY:
                error = "Invalid listing moderation request."
            else:
                execute("UPDATE crops SET availability=%s WHERE crop_id=%s", (avail, cid))
                session["admin_cp_success"] = f"Listing availability updated to {avail}."
                return redirect(url_for("admin_crops_prices"))

    listings = query(
        """SELECT c.crop_id, c.crop_name, c.price_per_kg, c.availability, c.quantity_kg,
                  f.full_name, f.state, f.district,
                  (SELECT mp.average_price
                   FROM market_prices mp
                   WHERE LOWER(mp.crop_name)=LOWER(c.crop_name)
                     AND LOWER(mp.state)=LOWER(f.state)
                     AND LOWER(mp.district)=LOWER(f.district)
                   ORDER BY mp.price_date DESC LIMIT 1) AS market_avg,
                  (SELECT lr.report_id FROM listing_reports lr WHERE lr.crop_id=c.crop_id AND lr.status='Pending' ORDER BY lr.created_at DESC LIMIT 1) AS report_id,
                  (SELECT lr.reason FROM listing_reports lr WHERE lr.crop_id=c.crop_id AND lr.status='Pending' ORDER BY lr.created_at DESC LIMIT 1) AS report_reason,
                  (SELECT lr.status FROM listing_reports lr WHERE lr.crop_id=c.crop_id ORDER BY lr.created_at DESC LIMIT 1) AS report_status
           FROM crops c
           JOIN farmer f ON c.farmer_id = f.farmer_id
           ORDER BY (report_id IS NOT NULL) DESC, c.crop_id DESC"""
    )
    flagged_count = sum(1 for row in listings if row.get("report_id"))
    categories = get_categories_list()
    states = [r["state"] for r in query("SELECT DISTINCT state FROM farmer ORDER BY state") if r["state"]] or ["Kerala"]
    districts = [r["district"] for r in query("SELECT DISTINCT district FROM farmer ORDER BY district") if r["district"]] or ["Ernakulam"]
    crops_list = [r["crop_name"] for r in query("SELECT DISTINCT crop_name FROM crops UNION SELECT DISTINCT crop_name FROM market_prices ORDER BY crop_name") if r["crop_name"]] or ["Tomato"]

    return render_template(
        "21_admin_crops_prices.html",
        listings=listings,
        categories=categories,
        states=states,
        districts=districts,
        crops_list=crops_list,
        flagged_count=flagged_count,
        error=error,
        success=success,
    )


@app.route("/admin/market-prices", methods=["GET", "POST"])
def admin_market_prices():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    error = session.pop("admin_mp_error", None)
    success = session.pop("admin_mp_success", None)

    if request.method == "POST":
        try:
            _upsert_market_price(request.form)
            session["admin_mp_success"] = f"Saved market price for {request.form.get('crop_name', '').strip()}."
            return redirect(url_for("admin_market_prices"))
        except ValueError as e:
            error = str(e)
        except mysql.connector.Error as e:
            app.logger.warning("admin_market_prices error: %s", e)
            error = "Could not save market price."

    prices = query(
        "SELECT * FROM market_prices ORDER BY price_date DESC, state, district, crop_name"
    )
    states = [r["state"] for r in query("SELECT DISTINCT state FROM market_prices UNION SELECT DISTINCT state FROM farmer ORDER BY state") if r["state"]] or ["Kerala"]
    districts = [r["district"] for r in query("SELECT DISTINCT district FROM market_prices UNION SELECT DISTINCT district FROM farmer ORDER BY district") if r["district"]] or ["Ernakulam"]
    crops_list = [r["crop_name"] for r in query("SELECT DISTINCT crop_name FROM market_prices UNION SELECT DISTINCT crop_name FROM crops ORDER BY crop_name") if r["crop_name"]] or ["Tomato"]

    return render_template(
        "33_admin_market_prices.html",
        prices=prices,
        states=states,
        districts=districts,
        crops_list=crops_list,
        error=error,
        success=success,
    )


@app.route("/admin/market-prices/import", methods=["POST"])
def admin_import_csv():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    next_url = safe_next_url(request.form.get("next"), url_for("admin_market_prices"))
    csv_file = request.files.get("csv_file")
    if not csv_file or not csv_file.filename:
        session["admin_mp_error"] = "Please choose a CSV file to import."
        session["admin_cp_error"] = session["admin_mp_error"]
        return redirect(next_url)

    try:
        raw = csv_file.stream.read().decode("utf-8-sig")
        reader = csv.DictReader(io.StringIO(raw))
        imported = 0
        for row in reader:
            cleaned = {str(k).strip().lower(): (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
            if not cleaned.get("crop_name"):
                continue
            _upsert_market_price(cleaned, source="CSV import")
            imported += 1
        msg = f"Imported {imported} market price record(s)."
        session["admin_mp_success"] = msg
        session["admin_cp_success"] = msg
    except (UnicodeDecodeError, ValueError, mysql.connector.Error) as e:
        msg = f"CSV import failed: {e}"
        session["admin_mp_error"] = msg
        session["admin_cp_error"] = msg
    return redirect(next_url)


@app.route("/admin/categories/add", methods=["POST"])
def admin_add_category():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    name = request.form.get("category_name", "").strip()
    if not name:
        session["admin_cp_error"] = "Category name cannot be empty."
    else:
        try:
            execute("INSERT INTO categories (category_name) VALUES (%s)", (name[:80],))
            session["admin_cp_success"] = f"Category '{name}' added."
        except mysql.connector.IntegrityError:
            session["admin_cp_error"] = f"Category '{name}' already exists."
    return redirect(url_for("admin_crops_prices"))


@app.route("/admin/orders", methods=["GET", "POST"])
def admin_orders():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    error = success = None

    if request.method == "POST":
        order_id = parse_int(request.form.get("order_id"))
        order_status = request.form.get("order_status", "").strip()
        payment_status = request.form.get("payment_status", "").strip()
        if not order_id or order_status not in VALID_ORDER_STATUSES or payment_status not in VALID_PAYMENT_STATUSES:
            error = "Invalid order or payment status."
        else:
            existing = query(
                "SELECT order_id, consumer_id, order_status FROM orders WHERE order_id=%s",
                (order_id,),
                one=True,
            )
            if not existing:
                error = "Order not found."
            else:
                con = get_db()
                cur = con.cursor(dictionary=True)
                try:
                    if order_status == "Cancelled" and existing["order_status"] != "Cancelled":
                        cur.execute("SELECT crop_id, quantity_kg FROM order_items WHERE order_id=%s", (order_id,))
                        for it in cur.fetchall():
                            cur.execute(
                                "UPDATE crops SET quantity_kg = quantity_kg + %s, availability='Available' WHERE crop_id=%s",
                                (it["quantity_kg"], it["crop_id"]),
                            )
                    cur.execute(
                        "UPDATE orders SET order_status=%s, payment_status=%s WHERE order_id=%s",
                        (order_status, payment_status, order_id),
                    )
                    cur.execute(
                        "UPDATE order_items SET item_status=%s WHERE order_id=%s",
                        (order_status, order_id),
                    )
                    con.commit()
                    add_notification(
                        "consumer",
                        existing["consumer_id"],
                        f"Order #LM-{order_id} updated",
                        f"Admin updated order status to {order_status} ({payment_status}).",
                        url_for("consumer_order_detail", order_id=order_id),
                    )
                    success = f"Order #LM-{order_id} updated."
                except mysql.connector.Error as e:
                    con.rollback()
                    app.logger.exception(e)
                    error = "Could not update order."
                finally:
                    cur.close()

    status_filter = request.args.get("status", "All").strip()
    if status_filter != "All" and status_filter in VALID_ORDER_STATUSES:
        orders = query(
            """SELECT o.*, con.full_name AS consumer_name, con.mobile AS consumer_mobile,
                      GROUP_CONCAT(CONCAT(c.crop_name, ' ', oi.quantity_kg, 'kg') SEPARATOR ', ') AS items_summary
               FROM orders o
               JOIN consumer con ON o.consumer_id = con.consumer_id
               LEFT JOIN order_items oi ON oi.order_id = o.order_id
               LEFT JOIN crops c ON oi.crop_id = c.crop_id
               WHERE o.order_status = %s
               GROUP BY o.order_id
               ORDER BY o.order_date DESC""",
            (status_filter,),
        )
    else:
        status_filter = "All"
        orders = query(
            """SELECT o.*, con.full_name AS consumer_name, con.mobile AS consumer_mobile,
                      GROUP_CONCAT(CONCAT(c.crop_name, ' ', oi.quantity_kg, 'kg') SEPARATOR ', ') AS items_summary
               FROM orders o
               JOIN consumer con ON o.consumer_id = con.consumer_id
               LEFT JOIN order_items oi ON oi.order_id = o.order_id
               LEFT JOIN crops c ON oi.crop_id = c.crop_id
               GROUP BY o.order_id
               ORDER BY o.order_date DESC"""
        )

    return render_template(
        "34_admin_orders.html",
        orders=orders,
        status_filter=status_filter,
        error=error,
        success=success,
    )


@app.route("/admin/reports")
def admin_reports():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    error = session.pop("admin_rep_error", None)
    success = session.pop("admin_rep_success", None)

    reports = query(
        """SELECT lr.*, c.crop_name, c.price_per_kg, c.availability,
                  f.full_name AS farmer_name,
                  con.full_name AS consumer_name,
                  con.full_name AS reporter_name
           FROM listing_reports lr
           JOIN crops c ON lr.crop_id = c.crop_id
           JOIN farmer f ON c.farmer_id = f.farmer_id
           LEFT JOIN consumer con ON lr.consumer_id = con.consumer_id
           ORDER BY (lr.status = 'Pending') DESC, lr.created_at DESC"""
    )
    top_crops = query(
        """SELECT c.crop_name,
                  COUNT(DISTINCT oi.order_id) AS order_count,
                  COALESCE(SUM(oi.quantity_kg), 0) AS total_kg,
                  COALESCE(SUM(oi.subtotal), 0) AS revenue,
                  COALESCE(SUM(oi.subtotal), 0) AS total_sales
           FROM order_items oi
           JOIN crops c ON oi.crop_id = c.crop_id
           WHERE oi.item_status <> 'Cancelled'
           GROUP BY c.crop_name
           ORDER BY total_kg DESC
           LIMIT 5"""
    )
    order_stats = query(
        """SELECT COUNT(*) AS total_orders,
                  COALESCE(SUM(CASE WHEN order_status <> 'Cancelled' THEN total_amount ELSE 0 END), 0) AS revenue,
                  COALESCE(SUM(CASE WHEN order_status <> 'Cancelled' THEN total_amount ELSE 0 END), 0) AS total_revenue,
                  COALESCE(SUM(CASE WHEN order_status = 'Delivered' THEN 1 ELSE 0 END), 0) AS delivered_count,
                  COALESCE(SUM(CASE WHEN order_status = 'Delivered' THEN 1 ELSE 0 END), 0) AS delivered_orders,
                  COALESCE(SUM(CASE WHEN order_status = 'Cancelled' THEN 1 ELSE 0 END), 0) AS cancelled_count
           FROM orders""",
        one=True,
    ) or {
        "total_orders": 0,
        "revenue": 0,
        "total_revenue": 0,
        "delivered_count": 0,
        "delivered_orders": 0,
        "cancelled_count": 0,
    }
    order_stats["pending_reports"] = sum(1 for r in reports if r.get("status") == "Pending")
    return render_template(
        "35_admin_reports.html",
        reports=reports,
        chart_values=admin_7day_chart(),
        top_crops=top_crops,
        order_stats=order_stats,
        error=error,
        success=success,
    )


@app.route("/admin/reports/resolve", methods=["POST"])
def admin_resolve_report():
    if not require_role("admin"):
        return redirect(url_for("admin_login"))
    report_id = parse_int(request.form.get("report_id"))
    decision = request.form.get("decision", "").strip()
    next_url = safe_next_url(request.form.get("next"), url_for("admin_reports"))

    if not report_id or decision not in ("Kept", "Removed"):
        session["admin_rep_error"] = "Invalid report action."
        session["admin_cp_error"] = "Invalid report action."
        return redirect(next_url)

    rep = query(
        """SELECT lr.report_id, lr.crop_id, c.crop_name, c.farmer_id
           FROM listing_reports lr
           JOIN crops c ON lr.crop_id = c.crop_id
           WHERE lr.report_id = %s""",
        (report_id,),
        one=True,
    )
    if not rep:
        session["admin_rep_error"] = "Report not found."
        return redirect(next_url)

    execute("UPDATE listing_reports SET status=%s WHERE report_id=%s", (decision, report_id))
    if decision == "Removed":
        execute("UPDATE crops SET availability='Out of stock' WHERE crop_id=%s", (rep["crop_id"],))
        add_notification(
            "farmer",
            rep["farmer_id"],
            f"Listing '{rep['crop_name']}' flagged",
            "An administrator marked your listing Out of stock following a report.",
            url_for("my_crops"),
        )
    msg = f"Report #{report_id} marked as {decision}."
    session["admin_rep_success"] = msg
    session["admin_cp_success"] = msg
    return redirect(next_url)


@app.errorhandler(413)
def too_large(_):
    return "File is too large. Maximum upload size is 5 MB.", 413


@app.errorhandler(400)
def bad_request(err):
    return f"Bad request: {getattr(err, 'description', 'Invalid submission.')}", 400


if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")
