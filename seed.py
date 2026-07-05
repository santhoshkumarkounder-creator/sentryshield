# SentryShield  -  Author: Santhoshkumar  (https://github.com/santhoshkumarkounder-creator)
"""Initialise the database and create the default admin account.

Usage:
    python seed.py                       # creates admin / admin123
    python seed.py myname mypassword     # custom credentials
"""
import sys
from werkzeug.security import generate_password_hash
import db


def main():
    username = sys.argv[1] if len(sys.argv) > 1 else "admin"
    password = sys.argv[2] if len(sys.argv) > 2 else "admin123"
    db.init_db()
    if db.get_user(username):
        print(f"User '{username}' already exists - nothing to do.")
        return
    db.create_user(username, generate_password_hash(password))
    print(f"Database ready. Login with  username: {username}  password: {password}")
    print("Change this password after first login in a real deployment.")


if __name__ == "__main__":
    main()
