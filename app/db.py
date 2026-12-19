"""Database models (SQLAlchemy 2). SQLite by default; any SQLAlchemy URL works."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint,
                        create_engine, event)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

from .config import settings


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    type_annotation_map = {dict: JSON, list: JSON}


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    # Only "admin" exists today; the column is here so RBAC can be added later.
    role: Mapped[str] = mapped_column(String(32), default="admin")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Group(Base):
    __tablename__ = "groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    # Interface roles used by group policies, e.g. ["WAN", "LAN"]; each member maps
    # a role to its own port names.
    roles: Mapped[list] = mapped_column(JSON, default=list)
    devices: Mapped[list["Device"]] = relationship(back_populates="group")


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    host: Mapped[str] = mapped_column(String(255))
    https_port: Mapped[int] = mapped_column(Integer, default=443)
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    vdom: Mapped[str] = mapped_column(String(32), default="root")
    hostname: Mapped[str] = mapped_column(String(64), default="")
    model: Mapped[str] = mapped_column(String(64), default="")
    serial: Mapped[str] = mapped_column(String(64), default="")
    version: Mapped[str] = mapped_column(String(32), default="")  # "7.4.3"
    build: Mapped[str] = mapped_column(String(32), default="")
    api_user: Mapped[str] = mapped_column(String(64), default="")
    api_token_enc: Mapped[str] = mapped_column(Text, default="")
    ssh_hostkey: Mapped[str] = mapped_column(Text, default="")
    tls_fingerprint: Mapped[str] = mapped_column(String(128), default="")
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="SET NULL"), nullable=True)
    group: Mapped[Group | None] = relationship(back_populates="devices")
    intf_map: Mapped[dict] = mapped_column(JSON, default=dict)  # role -> [port, ...]
    status: Mapped[str] = mapped_column(String(32), default="new")  # online/offline/error
    status_detail: Mapped[str] = mapped_column(Text, default="")
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_sync: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_checksum: Mapped[str] = mapped_column(String(128), default="")
    last_drift_check: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resources: Mapped[dict] = mapped_column(JSON, default=dict)  # cpu/mem/sessions/uptime snapshot
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ConfigObject(Base):
    """The stored (staged) config. Edits change these rows; nothing reaches a
    FortiGate until a commit, which compares them with ``Deployment`` rows."""

    __tablename__ = "objects"
    __table_args__ = (UniqueConstraint("scope", "group_id", "device_id", "tbl", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    scope: Mapped[str] = mapped_column(String(16))  # global | group | device
    group_id: Mapped[int | None] = mapped_column(ForeignKey("groups.id", ondelete="CASCADE"), nullable=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=True)
    tbl: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(128))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    seq: Mapped[int] = mapped_column(Integer, default=0)  # policy order within its scope
    deleted: Mapped[bool] = mapped_column(Boolean, default=False)  # tombstone until removed everywhere
    secret_enc: Mapped[str] = mapped_column(Text, default="")  # e.g. admin password, cleared after commit
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class Deployment(Base):
    """What the manager last put on (or imported from) one device for one object."""

    __tablename__ = "deployments"
    __table_args__ = (UniqueConstraint("object_id", "device_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    object_id: Mapped[int] = mapped_column(ForeignKey("objects.id", ondelete="CASCADE"))
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    remote_mkey: Mapped[str] = mapped_column(String(128), default="")
    hash: Mapped[str] = mapped_column(String(64), default="")
    data: Mapped[dict] = mapped_column(JSON, default=dict)  # rendered data as pushed
    deployed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DriftItem(Base):
    __tablename__ = "drift"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    object_id: Mapped[int | None] = mapped_column(ForeignKey("objects.id", ondelete="CASCADE"), nullable=True)
    tbl: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(128))
    remote_mkey: Mapped[str] = mapped_column(String(128), default="")
    kind: Mapped[str] = mapped_column(String(16))  # modified | missing | extra
    device_data: Mapped[dict] = mapped_column(JSON, default=dict)
    stored_data: Mapped[dict] = mapped_column(JSON, default=dict)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CommitLog(Base):
    __tablename__ = "commits"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    username: Mapped[str] = mapped_column(String(64), default="")
    status: Mapped[str] = mapped_column(String(16), default="running")  # ok | partial | failed
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    result: Mapped[dict] = mapped_column(JSON, default=dict)


class AuditLog(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    username: Mapped[str] = mapped_column(String(64), default="")
    action: Mapped[str] = mapped_column(String(64))
    detail: Mapped[str] = mapped_column(Text, default="")


def make_engine(url: str):
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 30}
    eng = create_engine(url, future=True, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(eng, "connect")
        def _pragmas(dbapi_conn, _):  # noqa: ANN001
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.close()
    return eng


engine = make_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def init_db() -> None:
    Base.metadata.create_all(engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
