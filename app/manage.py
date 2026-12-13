"""Admin commands. Run inside the container:

    docker compose exec app python -m app.manage reset-password            # resets FGTMGR_ADMIN_USER
    docker compose exec app python -m app.manage reset-password someone    # resets or creates 'someone'
    docker compose exec app python -m app.manage list-users

reset-password prompts for the new password (typed twice, not echoed). For scripts, pipe it in
with --password-stdin:  printf '%s' "$NEWPW" | docker compose exec -T app python -m app.manage reset-password --password-stdin
"""
import argparse
import getpass
import sys

from .config import settings
from .crypto import hash_password
from .db import Base, SessionLocal, engine
from .models import AuditLog, User


def reset_password(username: str, password: str) -> bool:
    """Set the password, creating the user if needed. Returns True if the user was created."""
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        user = db.query(User).filter_by(username=username).one_or_none()
        created = user is None
        if created:
            user = User(username=username, password_hash="")
            db.add(user)
        user.password_hash = hash_password(password)
        db.add(AuditLog(actor="cli", action="user-create" if created else "password-reset", detail=username))
        db.commit()
    return created


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.manage")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reset-password", help="set a manager user's password (creates the user if missing)")
    r.add_argument("username", nargs="?", default=settings.admin_user)
    r.add_argument("--password-stdin", action="store_true", help="read the new password from stdin")
    sub.add_parser("list-users", help="list manager users")
    args = p.parse_args(argv)

    if args.cmd == "list-users":
        with SessionLocal() as db:
            for u in db.query(User).order_by(User.username):
                print(u.username)
        return 0

    if args.password_stdin:
        pw = sys.stdin.read().rstrip("\r\n")
    else:
        pw = getpass.getpass(f"New password for {args.username}: ")
        if pw != getpass.getpass("Type it again: "):
            print("Passwords do not match; nothing changed.", file=sys.stderr)
            return 1
    if len(pw) < 8:
        print("Use at least 8 characters; nothing changed.", file=sys.stderr)
        return 1
    created = reset_password(args.username, pw)
    print(f"{'Created user' if created else 'Password updated for'} {args.username}. Sign in at the login page.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
