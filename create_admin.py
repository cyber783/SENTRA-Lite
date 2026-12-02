import getpass
import sqlite3

from werkzeug.security import generate_password_hash

from db import get_connection, init_db


def main():
    init_db()  # make sure the tables exist

    username = input("Admin username: ").strip()
    password = getpass.getpass("Admin password: ")      # typing is hidden
    confirm = getpass.getpass("Confirm password: ")

    if not username or len(username) > 50:
        print("Username must be 1 to 50 characters.")
        return
    if len(password) < 8:
        print("Password must be at least 8 characters.")
        return
    if password != confirm:
        print("Passwords do not match.")
        return

    password_hash = generate_password_hash(password)    # scramble the password

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
            (username, password_hash),
        )
        conn.commit()
        print(f"Admin '{username}' created successfully.")
    except sqlite3.IntegrityError:
        print("That username already exists.")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
