# Local Farmer Market: Architecture

Server-rendered Flask application with a MySQL database. Three authenticated roles (farmer, consumer, admin) plus guest browsing share one codebase, one stylesheet, and one 12-table database.

**Stack:** Python 3, Flask 3.x, MySQL (`mysql-connector-python` 8.3+), Jinja2, HTML5, CSS3, `python-dotenv`, `Werkzeug` 3.x, `Pillow`.

## 1. System context

```mermaid
flowchart LR
    F[Farmer<br/>browser] --> APP
    C[Consumer / Guest<br/>browser] --> APP
    A[Admin<br/>browser] --> APP
    APP[Flask app<br/>app.py] --> DB[(MySQL<br/>local_farmer_market<br/>12 tables)]
    APP --> FS[/uploads folder<br/>id_proofs, crop_photos/]
    ENV[.env file] -.config.-> APP
    AG[Agmarknet API<br/>future integration] -.future.-> APP
    PG[Payment gateway<br/>future integration] -.future.-> APP
```

Everything runs in one process. Market prices are entered manually or imported from CSV by the admin; payment and delivery tracking are simulated within the app without external gateway or courier APIs.

## 2. Request flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant R as Flask route
    participant S as Session cookie
    participant D as MySQL (via g)
    participant T as Jinja2 template
    B->>R: HTTP request
    opt POST request
        R->>S: verify_csrf() matches csrf_token
    end
    R->>S: read role and user_id
    alt role does not match
        R-->>B: redirect to role login
    else role ok
        R->>D: parameterised SQL (query / execute / tx)
        D-->>R: rows
        R->>T: render_template(data)
        T-->>B: HTML page
    end
```

Helpers in `app.py`: `get_db()` and `close_db()` manage one MySQL connection per request on `flask.g`; `query()` (read, returns dict rows), `execute()` (write, returns last id), `current_farmer()`, `current_consumer()`, `current_admin()`, `is_consumer_or_guest()`, `require_role()`, `cart_data()`, `totals()`, `save_upload()`, `crop_photo_url()`, `build_timeline_steps()`, `build_price_chart()`, `add_notification()`, and `notify_admins()`.

## 3. Components

```mermaid
flowchart TB
    subgraph Presentation
        TPL[Templates/ 35 Jinja2 files<br/>34 active + 02_role_login placeholder]
        CSS[Static/css/style.css]
    end
    subgraph Application [app.py]
        AUTH[Auth, guest, forgot-password<br/>CSRF & rate limiting]
        FARM[Farmer routes<br/>dashboard, crops CRUD, orders, reviews, profile, notifications]
        CONS[Consumer routes<br/>home, categories, search, local prices, orders, profile, help, notifications]
        ORD[Order & interaction routes<br/>cart, delivery, payment, confirmation, cancel, inquiry, report, review]
        ADM[Admin routes<br/>dashboard, farmers-users, ID proofs, crops-prices, market-prices, CSV, orders, reports]
        UTIL[Helpers<br/>get_db, query, execute, cart_data, totals, save_upload]
    end
    subgraph Data
        DB[(MySQL, 12 tables)]
        FILES[uploads/]
    end
    TPL --- Application
    CSS --- TPL
    AUTH --> UTIL
    FARM --> UTIL
    CONS --> UTIL
    ORD --> UTIL
    ADM --> UTIL
    UTIL --> DB
    UTIL --> FILES
```

| Component | Files | Responsibility |
| --- | --- | --- |
| Web app | `app.py` | 51 custom routes, CSRF/rate-limit hooks, upload validation, 400/413 handlers |
| Database setup | `database.py` | Creates database and 12 tables (empty schema only, no auto-seeding); idempotent password hash migration (`migrate_database()`) |
| Admin bootstrap | `create_admin.py` | Prompts for name, email, password; stores a Werkzeug hash |
| Pages | `Templates/01_index.html` to `35_admin_reports.html` | 34 active screens matching the UI mockups + `02_role_login.html` unused placeholder |
| Style | `Static/css/style.css` | Single shared stylesheet (~6,351 lines) preserving all original tokens and selectors |
| Files | `uploads/id_proofs`, `uploads/crop_photos` | Random UUID file names validated by extension + content (`%PDF-` / Pillow); crop photos served via `/uploads/crop-photos/<filename>`, ID proofs via admin-only `/admin/id-proof/<farmer_id>` |
| Config | `.env`, `.env.example` | `DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`, `FLASK_SECRET_KEY`, optional `FLASK_ENV`/`FLASK_DEBUG` |

## 4. Data model

```mermaid
erDiagram
    farmer ||--o{ crops : lists
    consumer ||--o{ orders : places
    orders ||--|{ order_items : contains
    crops ||--o{ order_items : "sold as"
    orders ||--o| reviews : receives
    consumer ||--o{ reviews : writes
    farmer ||--o{ reviews : receives
    crops ||--o{ reviews : "reviewed for"
    crops ||--o{ listing_reports : flagged
    consumer ||--o{ listing_reports : reports
    farmer ||--o{ inquiries : receives
    consumer ||--o{ inquiries : sends
    crops ||--o{ inquiries : "asked about"

    farmer {
        int farmer_id PK
        string mobile UK
        string email UK
        string password "hashed"
        string state
        string district
        string id_proof
        enum status "Pending, Approved, Rejected, Blocked"
    }
    consumer {
        int consumer_id PK
        string mobile UK
        string email UK
        string password "hashed"
        string state
        string city
    }
    admin {
        int admin_id PK
        string email UK
        string password "hashed"
    }
    crops {
        int crop_id PK
        int farmer_id FK
        string crop_name
        string category
        decimal quantity_kg
        decimal price_per_kg
        enum availability "Available, Out of stock"
    }
    market_prices {
        int price_id PK
        string crop_name
        string state
        string district
        date price_date
        decimal lowest_price
        decimal average_price
        decimal highest_price
        string source
    }
    orders {
        int order_id PK
        int consumer_id FK
        enum delivery_method "Home delivery, Pickup"
        enum payment_method "UPI, Card, COD"
        enum payment_status "Pending, Paid, Failed"
        decimal total_amount
        enum order_status "Placed to Delivered, Cancelled"
    }
    order_items {
        int item_id PK
        int order_id FK
        int crop_id FK
        decimal quantity_kg
        decimal unit_price
        enum item_status
    }
    categories {
        int category_id PK
        string category_name UK
    }
    reviews {
        int review_id PK
        int order_id FK
        int consumer_id FK
        int farmer_id FK
        int crop_id FK "nullable"
        tinyint rating
    }
    listing_reports {
        int report_id PK
        int crop_id FK
        int consumer_id FK "nullable"
        string reason
        enum status "Pending, Kept, Removed"
    }
    inquiries {
        int inquiry_id PK
        int farmer_id FK
        int consumer_id FK
        int crop_id FK "nullable"
        text message
        text reply
        enum status "Open, Replied, Closed"
    }
    notifications {
        int notification_id PK
        enum user_role "farmer, consumer, admin"
        int user_id
        string title
        tinyint is_read
    }
```

Notes:
- `market_prices` has no foreign key. It is matched to users by `state` and `district` text (consumer `city` is matched against `district`). `UNIQUE (crop_name, state, district, price_date)` keeps one row per crop, place, and day.
- Core order/user foreign keys use `ON UPDATE CASCADE ON DELETE RESTRICT`, so a crop that appears in an order cannot be deleted (attempting deletion in `/farmer/crops/delete/<id>` catches `IntegrityError` and marks it `Out of stock` instead). `listing_reports.crop_id` uses `ON DELETE CASCADE`; optional `crop_id`/`consumer_id` links use `ON DELETE SET NULL`.
- `reviews` enforces `UNIQUE (order_id, consumer_id)` so a consumer can submit one review per delivered order.
- `notifications` stores role-scoped (`farmer`, `consumer`, `admin`) alerts without a cross-table FK.

## 5. Roles and access

| Role | Login / Entry route | Session role | Can reach |
| --- | --- | --- | --- |
| Public | `/`, `/login/<role>`, `/forgot-password`, `/uploads/crop-photos/<filename>` | none | Landing, login/register pages, email+mobile password reset (farmer/consumer), crop photos |
| Farmer | `/farmer/login` | `farmer` | Dashboard, my crops, add/edit/delete crop, `/api/market-price-hint`, orders & inquiries, reviews, profile, notifications |
| Guest | `/consumer/guest` | `guest` | Consumer home, categories, search, local prices, cart, help (prompted to log in for checkout, orders, profile, reviews, inquiries, reports) |
| Consumer | `/consumer/login` | `consumer` | All guest pages plus delivery, payment, confirmation, my orders, order detail & cancel, inquiry, report, review, profile, notifications |
| Admin | `/admin/login` | `admin` | Dashboard, farmers & users, `/admin/id-proof/<farmer_id>`, crops & prices, market prices, CSV import, add category, orders, reports & resolve |

Protected routes check `require_role()` / `current_*()` and redirect to the matching login page otherwise. Farmer crop and order actions filter by `farmer_id`, and consumer order/profile/notification queries filter by `consumer_id`.

## 6. Key flows

### 6.1 Farmer onboarding

```mermaid
stateDiagram-v2
    [*] --> Pending: register with ID proof
    Pending --> Approved: admin approves
    Pending --> Rejected: admin rejects
    Approved --> Blocked: admin blocks
    Rejected --> Approved: admin reconsiders
    Blocked --> Approved: admin unblocks
    Approved --> [*]: can log in and list crops
```

Only `Approved` farmers can log in, and every consumer crop, home, category, search, cart, and order query filters `f.status = 'Approved'`.

### 6.2 Order placement and fulfillment

```mermaid
sequenceDiagram
    participant U as Consumer
    participant A as Flask
    participant D as MySQL
    participant F as Farmer
    U->>A: add to cart (session)
    U->>A: delivery details (session)
    U->>A: POST /consumer/payment
    A->>D: BEGIN, INSERT orders (Placed)
    loop each cart item
        A->>D: SELECT crop + farmer FOR UPDATE
        alt approved & stock ok
            A->>D: INSERT order_items (Placed)
            A->>D: UPDATE crops quantity, Out of stock at 0
        else not available / short stock
            A->>D: ROLLBACK
            A-->>U: error, update your cart
        end
    end
    A->>D: COMMIT + notify farmer & consumer
    A-->>U: redirect to confirmation
    F->>A: POST /farmer/orders (Confirmed -> Packed -> Out for delivery -> Delivered)
    A->>D: update item_status & sync orders.order_status
```

Pricing: `subtotal = sum(price x kg)`; discount = 5% of subtotal when subtotal >= ₹300; delivery fee = ₹30 for home delivery, ₹0 for pickup; `total = subtotal - discount + delivery fee`. Payment status is `Paid` for UPI and Card, `Pending` for COD. Consumers can cancel `Placed` orders (restoring crop stock); farmers/admins can also cancel and restore stock. Once `Delivered`, consumers can submit a 1–5 star review.

### 6.3 Market price and insights

```mermaid
flowchart LR
    ADMIN[Admin manual entry or CSV import] -->|INSERT ... ON DUPLICATE KEY UPDATE| MP[(market_prices)]
    MP -->|/api/market-price-hint| ADDCROP[Farmer: Add / Edit crop hint]
    MP -->|latest + 7-day history| LOCAL[Consumer: Local prices & sparklines]
    MP -->|latest + 7-day SVG chart| SEARCH[Consumer: Search insight]
```

## 7. Page map

```mermaid
flowchart TB
    HOME[/ 01 Landing/] --> FL[03 Farmer login]
    HOME --> CL[08 Consumer login]
    HOME --> AL[18 Admin login]
    FL --> FP[22 Forgot password]
    CL --> FP
    FL --> FR[04 Farmer register]
    FL --> FD[05 Farmer dashboard] --> MC[06 My crops] --> AC[07 Add crop]
    MC --> EC[23 Edit crop]
    FD --> FO[24 Farmer orders & inquiries]
    FD --> FRV[25 Farmer reviews]
    FD --> FPR[26 Farmer profile]
    FD --> FN[27 Farmer notifications]
    CL --> CR[09 Consumer register]
    CL -->|Login or Guest| CH[10 Consumer home] --> CAT[11 Categories]
    CH --> SR[12 Search] --> CART[14 Cart]
    CH --> LP[13 Local prices]
    CH --> HLP[31 Help]
    CH --> CO[28 My orders] --> COD[29 Order detail & review]
    CH --> CP[30 Consumer profile]
    CH --> CN[32 Consumer notifications]
    CART --> DEL[15 Delivery] --> PAY[16 Payment] --> CONF[17 Confirmation]
    AL --> AD[19 Admin dashboard] --> AF[20 Farmers and users]
    AD --> AP[21 Crops and prices]
    AD --> AMP[33 Market prices & CSV]
    AD --> AO[34 Admin orders]
    AD --> AR[35 Admin reports]
```

## 8. Security posture

| Topic | Current state | Notes / Remaining hardening |
| --- | --- | --- |
| Passwords | Werkzeug hashing (`generate_password_hash` / `check_password_hash`) for **all** roles (`farmer`, `consumer`, `admin`); `database.py` migrates any legacy plain-text rows | Complete |
| SQL injection | Parameterised `%s` queries everywhere | Keep the rule |
| CSRF | Session `_csrf_token` verified in `before_request` on all POST requests; hidden `csrf_token` in every POST form | Logout routes accept GET and POST (consider POST-only logout) |
| Session | `HttpOnly`, `SameSite=Lax`, `Secure` when `FLASK_ENV=production`, 7-day permanent lifetime | Remove random fallback for `FLASK_SECRET_KEY` in production |
| Uploads | Extension whitelist + content checks (`%PDF-` magic header, Pillow `Image.verify()`), UUID names, 5 MB limit; ID proofs behind admin-only `/admin/id-proof/<id>` | Keep persistent storage for hosted deployments |
| Rate limiting | In-memory sliding-window limiter (20 req/60s) on login, register, and forgot-password POSTs | Use Redis/Flask-Limiter if running multiple worker processes |
| Debug | `FLASK_DEBUG=0` by default (`app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1")`) | Keep `0` in hosted environments |

## 9. Remaining enhancements and technical debt

| Item | Current state | Planned / Future change |
| --- | --- | --- |
| Payment processing | Simulated UPI / Card / COD selection | Real payment gateway integration |
| Agmarknet price feed | Admin manual entry + CSV upload | Live Agmarknet API integration |
| Distance & courier tracking | Displays farmer district/state and farmer/admin order stage updates | Live GPS/delivery partner tracking |
| Consumer `city` vs `district` | `consumer.city` is matched to `market_prices.district` | Rename or separate `district` field in consumer profile |
| Monolithic `app.py` | ~3,100 lines in one file; no automated `pytest` suite or non-unique SQL indexes | Split into Flask blueprints, add `pytest` suite and indexes on `crops(availability, crop_name)`, `crops(farmer_id)`, `orders(consumer_id)` |

## 10. Run it

```text
py -m venv .venv && .venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env        # fill DB_* and FLASK_SECRET_KEY
python database.py            # creates database and 12 empty tables (no auto-seeded demo rows)
python create_admin.py        # creates initial admin login
python app.py                 # http://127.0.0.1:5000
```
