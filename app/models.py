"""Data model.

Ownership of configuration is split three ways:

* GlobalObject  - the shared library (addresses, FQDNs, address groups, services, service groups).
                  Any device or group can use an entry; it is pushed to a FortiGate only when assigned.
* GroupObject   - objects and firewall policies owned by a DeviceGroup; every member gets them.
* Device-local  - interfaces, DNS, local admins (and anything for an ungrouped device) live only
                  in that device's StoredSection rows.

StoredSection is the manager's copy of one CMDB table (or singleton) on one device: the
"stored configuration". Drift = StoredSection.data != what the FortiGate returns now.
"""
from datetime import datetime, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class DeviceGroup(Base):
    __tablename__ = "device_groups"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    devices: Mapped[list["Device"]] = relationship(back_populates="group")
    objects: Mapped[list["GroupObject"]] = relationship(back_populates="group", cascade="all, delete-orphan")


class Device(Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    mgmt_ip: Mapped[str] = mapped_column(String(64))
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    https_port: Mapped[int] = mapped_column(Integer, default=443)
    hostname: Mapped[str] = mapped_column(String(64), default="")
    serial: Mapped[str] = mapped_column(String(32), default="", index=True)
    model: Mapped[str] = mapped_column(String(32), default="")          # e.g. FortiGate-60F
    firmware: Mapped[str] = mapped_column(String(64), default="")       # e.g. v7.4.4,build2662
    version_tree: Mapped[str] = mapped_column(String(8), default="")    # 7.2 / 7.4 / 7.6
    multi_vdom: Mapped[bool] = mapped_column(Boolean, default=False)
    api_user: Mapped[str] = mapped_column(String(64), default="")
    api_token_enc: Mapped[str] = mapped_column(Text, default="")        # Fernet-encrypted
    ssh_host_key_fp: Mapped[str] = mapped_column(String(128), default="")  # pinned on onboarding
    tls_cert_fp: Mapped[str] = mapped_column(String(128), default="")      # pinned on onboarding
    status: Mapped[str] = mapped_column(String(32), default="new")      # new/online/unreachable/drift
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_drift_check: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    group_id: Mapped[int | None] = mapped_column(ForeignKey("device_groups.id"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    group: Mapped[DeviceGroup | None] = relationship(back_populates="devices")
    sections: Mapped[list["StoredSection"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    snapshots: Mapped[list["ConfigSnapshot"]] = relationship(back_populates="device", cascade="all, delete-orphan")


class GlobalObject(Base):
    """Library entry. `data` is the FortiOS CMDB JSON body for the entry (minus the name)."""
    __tablename__ = "global_objects"
    __table_args__ = (UniqueConstraint("kind", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))   # address | addrgrp | service | servicegrp
    name: Mapped[str] = mapped_column(String(79))
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    comment: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class ObjectAssignment(Base):
    """Puts a GlobalObject on a group (all members) or on a single device."""
    __tablename__ = "object_assignments"
    id: Mapped[int] = mapped_column(primary_key=True)
    global_object_id: Mapped[int] = mapped_column(ForeignKey("global_objects.id", ondelete="CASCADE"))
    group_id: Mapped[int | None] = mapped_column(ForeignKey("device_groups.id", ondelete="CASCADE"), nullable=True)
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), nullable=True)


class GroupObject(Base):
    """Objects/policies owned by a group. kind adds 'policy'; position orders policies."""
    __tablename__ = "group_objects"
    __table_args__ = (UniqueConstraint("group_id", "kind", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    group_id: Mapped[int] = mapped_column(ForeignKey("device_groups.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(79))
    position: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict] = mapped_column(JSON, default=dict)
    group: Mapped[DeviceGroup] = relationship(back_populates="objects")


class StoredSection(Base):
    """The manager's stored copy of one CMDB path on one device."""
    __tablename__ = "stored_sections"
    __table_args__ = (UniqueConstraint("device_id", "path"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    path: Mapped[str] = mapped_column(String(128))       # e.g. firewall/address
    data: Mapped[list | dict] = mapped_column(JSON)      # normalized CMDB results
    digest: Mapped[str] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    device: Mapped[Device] = relationship(back_populates="sections")


class ConfigSnapshot(Base):
    """Full-text config backup taken at onboarding/pull/push time, for history and rollback."""
    __tablename__ = "config_snapshots"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"))
    reason: Mapped[str] = mapped_column(String(32))       # onboard | pull | pre-push | post-push
    firmware: Mapped[str] = mapped_column(String(64), default="")
    backup_text: Mapped[str] = mapped_column(Text, default="")
    digest: Mapped[str] = mapped_column(String(64), default="")
    taken_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    device: Mapped[Device] = relationship(back_populates="snapshots")


class OnboardingJob(Base):
    """Progress of one wizard run. The admin password is never written here."""
    __tablename__ = "onboarding_jobs"
    id: Mapped[int] = mapped_column(primary_key=True)
    mgmt_ip: Mapped[str] = mapped_column(String(64))
    requested_name: Mapped[str] = mapped_column(String(64), default="")
    state: Mapped[str] = mapped_column(String(16), default="queued")  # queued/running/done/failed
    log: Mapped[str] = mapped_column(Text, default="")
    device_id: Mapped[int | None] = mapped_column(ForeignKey("devices.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    device_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[str] = mapped_column(Text, default="")
