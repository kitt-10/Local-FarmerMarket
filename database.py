import os
import re

import mysql.connector
from dotenv import load_dotenv
from mysql.connector import Error
from werkzeug.security import generate_password_hash

load_dotenv()

# ============================================
# 1. MYSQL CONNECTION DETAILS
# ============================================

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "local_farmer_market")


def _safe_db_name(name: str) -> str:
    if not name or not re.fullmatch(r"[A-Za-z0-9_]+", name):
        raise ValueError(f"Invalid database name: {name!r}")
    return name


def _is_hashed_password(value: str) -> bool:
    return bool(value) and value.startswith(("scrypt:", "pbkdf2:", "argon2:"))


def create_tables(cursor) -> None:
    # ========================================
    # EXISTING 7 TABLES (structure untouched)
    # ========================================

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS farmer (
        farmer_id INT AUTO_INCREMENT PRIMARY KEY,
        full_name VARCHAR(100) NOT NULL,
        mobile VARCHAR(15) NOT NULL UNIQUE,
        email VARCHAR(100) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL,
        farm_name VARCHAR(100),
        state VARCHAR(50) NOT NULL,
        district VARCHAR(50) NOT NULL,
        village VARCHAR(100),
        pincode VARCHAR(10),
        farm_location VARCHAR(255),
        main_crops VARCHAR(255),
        id_proof VARCHAR(255),
        status ENUM(
            'Pending', 'Approved', 'Rejected', 'Blocked'
        ) DEFAULT 'Pending'
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS consumer (
        consumer_id INT AUTO_INCREMENT PRIMARY KEY,
        full_name VARCHAR(100) NOT NULL,
        mobile VARCHAR(15) NOT NULL UNIQUE,
        email VARCHAR(100) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL,
        pincode VARCHAR(10),
        state VARCHAR(50),
        city VARCHAR(50),
        location VARCHAR(255)
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS admin (
        admin_id INT AUTO_INCREMENT PRIMARY KEY,
        admin_name VARCHAR(100) NOT NULL,
        email VARCHAR(100) NOT NULL UNIQUE,
        password VARCHAR(255) NOT NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS crops (
        crop_id INT AUTO_INCREMENT PRIMARY KEY,
        farmer_id INT NOT NULL,
        crop_name VARCHAR(100) NOT NULL,
        category VARCHAR(50) NOT NULL,
        freshness_type VARCHAR(50),
        harvest_date DATE,
        quantity_kg DECIMAL(10,2) DEFAULT 0,
        price_per_kg DECIMAL(10,2) NOT NULL,
        pickup_location VARCHAR(255),
        description TEXT,
        photo VARCHAR(255),
        availability ENUM(
            'Available', 'Out of stock'
        ) DEFAULT 'Available',

        FOREIGN KEY (farmer_id)
            REFERENCES farmer(farmer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS market_prices (
        price_id INT AUTO_INCREMENT PRIMARY KEY,
        crop_name VARCHAR(100) NOT NULL,
        state VARCHAR(50) NOT NULL,
        district VARCHAR(50) NOT NULL,
        price_date DATE NOT NULL,
        lowest_price DECIMAL(10,2) NOT NULL,
        average_price DECIMAL(10,2) NOT NULL,
        highest_price DECIMAL(10,2) NOT NULL,
        source VARCHAR(100),

        UNIQUE KEY unique_market_price (
            crop_name, state, district, price_date
        )
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS orders (
        order_id INT AUTO_INCREMENT PRIMARY KEY,
        consumer_id INT NOT NULL,
        order_date DATETIME DEFAULT CURRENT_TIMESTAMP,

        delivery_method ENUM(
            'Home delivery', 'Pickup'
        ) NOT NULL,

        delivery_address VARCHAR(255),
        delivery_city VARCHAR(100),
        pincode VARCHAR(10),
        delivery_date DATE,
        time_slot VARCHAR(50),

        payment_method ENUM(
            'UPI', 'Card', 'COD'
        ),

        payment_status ENUM(
            'Pending', 'Paid', 'Failed'
        ) DEFAULT 'Pending',

        subtotal DECIMAL(10,2) NOT NULL,
        discount DECIMAL(10,2) DEFAULT 0,
        delivery_charge DECIMAL(10,2) DEFAULT 0,
        total_amount DECIMAL(10,2) NOT NULL,

        order_status ENUM(
            'Placed',
            'Confirmed',
            'Packed',
            'Out for delivery',
            'Delivered',
            'Cancelled'
        ) DEFAULT 'Placed',

        FOREIGN KEY (consumer_id)
            REFERENCES consumer(consumer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS order_items (
        item_id INT AUTO_INCREMENT PRIMARY KEY,
        order_id INT NOT NULL,
        crop_id INT NOT NULL,
        quantity_kg DECIMAL(10,2) NOT NULL,
        unit_price DECIMAL(10,2) NOT NULL,
        subtotal DECIMAL(10,2) NOT NULL,

        item_status ENUM(
            'Placed',
            'Confirmed',
            'Packed',
            'Out for delivery',
            'Delivered',
            'Cancelled'
        ) DEFAULT 'Placed',

        FOREIGN KEY (order_id)
            REFERENCES orders(order_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (crop_id)
            REFERENCES crops(crop_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT
    )
    """)


def create_feature_tables(cursor) -> None:
    # ========================================
    # NEW FEATURE TABLES
    # ========================================

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS categories (
        category_id INT AUTO_INCREMENT PRIMARY KEY,
        category_name VARCHAR(80) NOT NULL UNIQUE,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS reviews (
        review_id INT AUTO_INCREMENT PRIMARY KEY,
        order_id INT NOT NULL,
        consumer_id INT NOT NULL,
        farmer_id INT NOT NULL,
        crop_id INT NULL,
        rating TINYINT NOT NULL,
        comment TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

        UNIQUE KEY unique_order_consumer (order_id, consumer_id),

        FOREIGN KEY (order_id)
            REFERENCES orders(order_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (consumer_id)
            REFERENCES consumer(consumer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (farmer_id)
            REFERENCES farmer(farmer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (crop_id)
            REFERENCES crops(crop_id)
            ON UPDATE CASCADE
            ON DELETE SET NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS listing_reports (
        report_id INT AUTO_INCREMENT PRIMARY KEY,
        crop_id INT NOT NULL,
        consumer_id INT NULL,
        reason VARCHAR(255) NOT NULL,
        status ENUM('Pending', 'Kept', 'Removed') DEFAULT 'Pending',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

        FOREIGN KEY (crop_id)
            REFERENCES crops(crop_id)
            ON UPDATE CASCADE
            ON DELETE CASCADE,

        FOREIGN KEY (consumer_id)
            REFERENCES consumer(consumer_id)
            ON UPDATE CASCADE
            ON DELETE SET NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS inquiries (
        inquiry_id INT AUTO_INCREMENT PRIMARY KEY,
        farmer_id INT NOT NULL,
        consumer_id INT NOT NULL,
        crop_id INT NULL,
        message TEXT NOT NULL,
        reply TEXT,
        status ENUM('Open', 'Replied', 'Closed') DEFAULT 'Open',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

        FOREIGN KEY (farmer_id)
            REFERENCES farmer(farmer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (consumer_id)
            REFERENCES consumer(consumer_id)
            ON UPDATE CASCADE
            ON DELETE RESTRICT,

        FOREIGN KEY (crop_id)
            REFERENCES crops(crop_id)
            ON UPDATE CASCADE
            ON DELETE SET NULL
    )
    """)

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        notification_id INT AUTO_INCREMENT PRIMARY KEY,
        user_role ENUM('farmer', 'consumer', 'admin') NOT NULL,
        user_id INT NOT NULL,
        title VARCHAR(150) NOT NULL,
        message VARCHAR(255) NOT NULL,
        link VARCHAR(255),
        is_read TINYINT(1) DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)


def migrate_database(connection=None) -> None:
    """Idempotently ensure feature tables exist and hash any plain-text farmer/consumer passwords."""
    owns_connection = connection is None
    if owns_connection:
        db_name = _safe_db_name(DB_NAME)
        connection = mysql.connector.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD,
            database=db_name,
        )

    cursor = connection.cursor()
    try:
        create_feature_tables(cursor)

        migrated_farmers = 0
        cursor.execute("SELECT farmer_id, password FROM farmer")
        for farmer_id, password in cursor.fetchall():
            if password and not _is_hashed_password(password):
                cursor.execute(
                    "UPDATE farmer SET password = %s WHERE farmer_id = %s",
                    (generate_password_hash(password), farmer_id),
                )
                migrated_farmers += 1

        migrated_consumers = 0
        cursor.execute("SELECT consumer_id, password FROM consumer")
        for consumer_id, password in cursor.fetchall():
            if password and not _is_hashed_password(password):
                cursor.execute(
                    "UPDATE consumer SET password = %s WHERE consumer_id = %s",
                    (generate_password_hash(password), consumer_id),
                )
                migrated_consumers += 1

        connection.commit()
        print(
            f"Migration complete (hashed {migrated_farmers} farmer, "
            f"{migrated_consumers} consumer passwords)."
        )
    finally:
        cursor.close()
        if owns_connection and connection.is_connected():
            connection.close()


def main() -> None:
    connection = None
    cursor = None
    try:
        db_name = _safe_db_name(DB_NAME)
        connection = mysql.connector.connect(
            host=DB_HOST,
            user=DB_USER,
            password=DB_PASSWORD
        )
        cursor = connection.cursor()
        print("\nConnected to MySQL successfully!")

        cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{db_name}`")
        cursor.execute(f"USE `{db_name}`")
        print(f"Database `{db_name}` created/selected successfully!")

        create_tables(cursor)
        create_feature_tables(cursor)
        connection.commit()
        print("\nAll 12 tables created/verified successfully!")

        migrate_database(connection)

        print("\n========== DATABASE TABLES ==========")
        cursor.execute("SHOW TABLES")
        tables = [row[0] for row in cursor.fetchall()]
        for table in tables:
            print(table)

        print("\n========== RECORD COUNTS ==========")
        for table in tables:
            cursor.execute(f"SELECT COUNT(*) FROM `{table}`")
            count = cursor.fetchone()[0]
            print(f"{table}: {count} records")

        print("\n====================================")
        print("DATABASE SETUP COMPLETED SUCCESSFULLY!")
        print("====================================")

    except Error as e:
        if connection and connection.is_connected():
            connection.rollback()
        print("\nMYSQL ERROR:", e)
    except Exception as e:
        if connection and connection.is_connected():
            connection.rollback()
        print("\nERROR:", e)
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()
        print("\nMySQL connection closed.")


if __name__ == "__main__":
    main()
