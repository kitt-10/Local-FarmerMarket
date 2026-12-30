LOCAL FARMER MARKET - MYSQL VERSION
===================================

OVERVIEW
--------
Server-rendered Flask + MySQL application connecting Farmers, Consumers (and
Guest browsers), and Admins across 51 custom Flask endpoints and 34 active
HTML templates (`Templates/01_index.html` through `35_admin_reports.html`;
`02_role_login.html` is an unused placeholder) sharing `Static/css/style.css`.

1. OPEN THE PROJECT FOLDER
   Open the project folder in your terminal or IDE.

2. CREATE A VIRTUAL ENVIRONMENT (recommended)
   py -m venv .venv
   .venv\Scripts\activate
   (Or use your global Python environment if packages are already installed.)

3. INSTALL PACKAGES
   pip install -r requirements.txt
   (Includes Flask, mysql-connector-python, python-dotenv, Werkzeug, and
   Pillow for crop photo and image ID-proof validation.)

4. CREATE YOUR `.env` FILE
   Create a `.env` file in the project root (do not share or commit it) with:
       DB_HOST=localhost
       DB_USER=root
       DB_PASSWORD=your_mysql_password
       DB_NAME=local_farmer_market
       FLASK_SECRET_KEY=replace-with-a-long-random-secret
       FLASK_DEBUG=0
       FLASK_ENV=development

5. CREATE THE MYSQL DATABASE AND TABLES
   Make sure MySQL Server is running, then run:
       python database.py
   - Creates `local_farmer_market` and all 12 tables:
     `farmer`, `consumer`, `admin`, `crops`, `market_prices`, `orders`,
     `order_items`, `categories`, `reviews`, `listing_reports`, `inquiries`,
     and `notifications`.
   - Schema-only setup: `database.py` inserts ZERO sample rows.
   - `migrate_database()` also idempotently ensures the feature tables exist
     and hashes any legacy plain-text passwords in `farmer` and `consumer`.

6. CREATE YOUR ADMIN LOGIN
       python create_admin.py
   Enter the admin name, email, and password (minimum 8 characters) when
   prompted. Passwords are stored as Werkzeug hashes.

7. START FLASK
       python app.py
   Open http://127.0.0.1:5000 (debug mode is off by default; set `FLASK_DEBUG=1`
   in `.env` only when local reloader/debugger output is needed).

PROJECT STRUCTURE
-----------------
- app.py: Flask application (51 custom endpoints, CSRF, rate limiting, uploads)
- database.py: MySQL database & 12-table schema setup + password migration
- create_admin.py: CLI script to create hashed admin accounts
- Templates/: 35 HTML templates (`01`..`35`; `02_role_login.html` unused)
- Static/css/style.css: shared stylesheet for all screens
- uploads/id_proofs/: farmer ID proof uploads (created automatically)
- uploads/crop_photos/: crop photo uploads (created automatically)
- lfm documents/: PRD, TRD, Synopsis, UI Mockups PDF, and architecture.md

CONNECTED FEATURES & SECURITY NOTES
-----------------------------------
- Password Security: All roles (`farmer`, `consumer`, `admin`) use Werkzeug
  password hashing (`generate_password_hash` / `check_password_hash`). Farmers
  and consumers can reset forgotten passwords via `/forgot-password` (requires
  matching email + mobile).
- Request & Session Security: CSRF token validation on all POST forms,
  sliding-window rate limiting on login/register/password-reset POSTs, and
  `HttpOnly` + `SameSite=Lax` session cookies.
- Uploads & File Serving: 5 MB upload limit (`413` handler), UUID filenames,
  and content validation (Pillow image verify / `%PDF-` magic header). Crop
  photos are served via `/uploads/crop-photos/<filename>`; farmer ID proofs
  are served exclusively to logged-in admins via `/admin/id-proof/<farmer_id>`.
- Farmer Workflow: Register with ID proof (`Pending`), login once `Approved`,
  dashboard with live stats & market comparison, add/edit/delete crops (deleting
  an ordered crop safely marks it `Out of stock`), live `/api/market-price-hint`,
  manage orders (`Confirmed` -> `Packed` -> `Out for delivery` -> `Delivered`
  or `Cancelled`), reply to consumer inquiries, view reviews, edit profile,
  and manage notifications.
- Consumer & Guest Workflow: Guest browse mode (`/consumer/guest`) for home,
  categories, search, local prices, cart, and help; authenticated checkout
  with transactional stock locking (`SELECT ... FOR UPDATE`), 5% discount on
  subtotals >= ₹300, ₹30 home delivery or free farm pickup, order history &
  tracking (`/consumer/orders`, `/consumer/orders/<order_id>`), cancel `Placed`
  orders, submit star reviews on `Delivered` orders, contact farmers, report
  listings, edit profile, and manage notifications.
- Admin Workflow: Dashboard with 7-day order chart, approve/reject/block
  farmers and view ID proofs, moderate crop listings and add categories,
  enter market prices or import CSV (`/admin/market-prices`,
  `/admin/market-prices/import`), manage orders (`/admin/orders`), and view
  analytics / resolve listing reports (`/admin/reports`).
- Demo Scope Limits: Payment selection (`UPI`, `Card`, `COD`) is a simulated
  project flow with no live payment gateway integration. Market prices are
  entered manually or imported via CSV by admins with no live Agmarknet API.
