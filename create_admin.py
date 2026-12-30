import os
import msvcrt
import mysql.connector

from dotenv import load_dotenv
from werkzeug.security import generate_password_hash

load_dotenv()


def get_password():
    password = ""
    print("Admin password (minimum 8 characters): ", end="", flush=True)
    while True:
        char = msvcrt.getwch()
        if char == "\r":
            print()
            break
        elif char == "\b":
            if password:
                password = password[:-1]
                print("\b \b", end="", flush=True)
        elif char == "\x03":
            raise KeyboardInterrupt
        elif char in ("\x00", "\xe0"):
            msvcrt.getwch()
        elif char.isprintable():
            password += char
            print("*", end="", flush=True)
    return password


def main():
    con = None
    cur = None
    try:
        con = mysql.connector.connect(
            host=os.getenv("DB_HOST", "localhost"),
            user=os.getenv("DB_USER", "root"),
            password=os.getenv("DB_PASSWORD", ""),
            database=os.getenv("DB_NAME", "local_farmer_market")
        )
    except mysql.connector.Error as e:
        print("\nDatabase connection failed:", e)
        return

    try:
        print("\n--- CREATE ADMIN ACCOUNT ---")
        name = input("Admin name: ").strip()
        email = input("Admin email: ").strip().lower()
        if not name or not email:
            print("Name and email cannot be empty.")
            return

        cur = con.cursor()
        cur.execute("SELECT admin_id FROM admin WHERE LOWER(email)=%s", (email,))
        if cur.fetchone():
            print("\nThis admin email already exists. No changes were made.")
            return

        password = get_password()
        if len(password) < 8:
            print("Password must contain at least 8 characters.")
            return

        cur.execute(
            "INSERT INTO admin (admin_name, email, password) VALUES (%s, %s, %s)",
            (name, email, generate_password_hash(password))
        )
        con.commit()
        print("\nAdmin account created successfully!")
        print("Admin ID:", cur.lastrowid)
        print("Email:", email)
    except mysql.connector.IntegrityError:
        if con: con.rollback()
        print("\nAn admin with this email already exists. No changes were made.")
    except mysql.connector.Error as e:
        if con: con.rollback()
        print("\nMySQL error:", e)
    finally:
        if cur: cur.close()
        if con and con.is_connected(): con.close()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAdmin creation cancelled.")
