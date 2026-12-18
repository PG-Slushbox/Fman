"""Admin commands, run inside the container:

    docker compose exec fman python -m app.manage reset-password [username]
    docker compose exec fman python -m app.manage list-users
"""
from __future__ import annotations

import getpass
import sys

from sqlalchemy import select

from .db import SessionLocal, User, init_db
from .security import hash_password


def main(argv: list[str]) -> int:
    init_db()
    cmd = argv[0] if argv else "help"
    db = SessionLocal()
    if cmd == "list-users":
        for u in db.scalars(select(User)):
            print(f"{u.username}\t{u.role}")
        return 0
    if cmd == "reset-password":
        users = db.scalars(select(User)).all()
        name = argv[1] if len(argv) > 1 else (users[0].username if len(users) == 1 else "")
        user = db.scalar(select(User).filter_by(username=name)) if name else None
        if user is None:
            print("No such user. Existing users:", ", ".join(u.username for u in users) or "(none: open the GUI "
                  "to create the first admin)")
            return 1
        pw = getpass.getpass(f"New password for {user.username}: ")
        if len(pw) < 8 or pw != getpass.getpass("Repeat: "):
            print("Passwords must match and be at least 8 characters.")
            return 1
        user.password_hash = hash_password(pw)
        db.commit()
        print("Password changed.")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
