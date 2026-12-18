
import os
import getpass
from pathlib import Path

import bcrypt
import psycopg
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

DB_CONFIG = {
    "host": os.environ["DB_HOST"],
    "port": int(os.environ["DB_PORT"]),
    "dbname": os.environ["DB_NAME"],
    "user": os.environ["DB_USER"],
    "password": os.environ["DB_PASSWORD"],
    "connect_timeout": 5,
}


def main():
    print("\n=== Reset Administrator Password ===\n")

    username = input("Admin username: ").strip()

    new_password = getpass.getpass("New password: ")
    confirm_password = getpass.getpass("Confirm new password: ")

    if not username or new_password != confirm_password:
        print("Error: Invalid input or passwords do not match.")
        return

    if len(new_password) < 12:
        print("Error: Password must contain at least 12 characters.")
        return

    password_bytes = new_password.encode("utf-8")

    if len(password_bytes) > 72:
        print("Error: Password exceeds bcrypt's 72-byte limit.")
        return

    password_hash = bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt(rounds=12)
    ).decode("utf-8")

    with psycopg.connect(**DB_CONFIG) as conn:
        result = conn.execute(
            """
            UPDATE app_users
            SET password_hash = %s,
                updated_at = NOW()
            WHERE username = %s
              AND role = 'admin'
            RETURNING user_id
            """,
            (password_hash, username)
        ).fetchone()

        if not result:
            print("Administrator account not found.")
            return

        conn.execute(
            """
            INSERT INTO audit_log (
                user_id, action, target_type, target_id
            )
            VALUES (%s, %s, %s, %s)
            """,
            (
                result[0],
                "ADMIN_PASSWORD_RESET",
                "app_users",
                str(result[0])
            )
        )

    print("\nAdministrator password updated successfully!")
    print("User ID:", result[0])


if __name__ == "__main__":
    main()
    