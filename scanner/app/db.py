from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event, inspect, text
from datetime import datetime

# Host/Port/ChangeLog are duplicated in webapp/app/models.py (separate Docker
# build contexts, no shared package) -- keep both files in sync when changing
# the schema. See CLAUDE.md's "Known Issues" section.

db = SQLAlchemy()


class Host(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    mac = db.Column(db.String(64), unique=True, nullable=False)
    ip = db.Column(db.String(64), nullable=True)
    vendor = db.Column(db.String(128))
    hostname = db.Column(db.String(128))
    os = db.Column(db.String(128))
    last_seen = db.Column(db.DateTime, default=datetime.utcnow)
    custom_name = db.Column(db.String(100), nullable=True)
    comments = db.Column(db.Text, nullable=True)
    ports = db.relationship("Port", backref="host", cascade="all, delete-orphan")
    status = db.Column(db.String(10), default="offline")  # "online" or "offline"
    consecutive_misses = db.Column(db.Integer, default=0, nullable=False)


class Port(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    host_id = db.Column(db.Integer, db.ForeignKey("host.id"), nullable=False)
    port = db.Column(db.Integer)
    protocol = db.Column(db.String(10))
    state = db.Column(db.String(20))
    service = db.Column(db.String(128))
    product = db.Column(db.String(128))
    version = db.Column(db.String(128))


class ChangeLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    mac = db.Column(db.String(64), nullable=False)
    old_ip = db.Column(db.String(64), nullable=True)
    new_ip = db.Column(db.String(64), nullable=True)
    change_type = db.Column(db.String(32), nullable=False)  # "new", "ip_change", etc.


def init_app(app):
    db.init_app(app)
    with app.app_context():

        @event.listens_for(db.engine, "connect")
        def _set_sqlite_pragma(dbapi_conn, _):
            """Enable WAL mode and a busy timeout so the scanner and webapp can
            share the SQLite file concurrently without "database is locked" errors."""
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA busy_timeout=10000")
            cur.close()

        db.create_all()
        _migrate()


def _migrate():
    """Add columns introduced after initial schema creation."""
    existing = [col["name"] for col in inspect(db.engine).get_columns("host")]
    if "consecutive_misses" not in existing:
        db.session.execute(
            text(
                "ALTER TABLE host ADD COLUMN consecutive_misses INTEGER NOT NULL DEFAULT 0"
            )
        )
        db.session.commit()


def get_all_known_macs():
    return [host.mac for host in Host.query.filter(Host.mac.isnot(None)).all()]


def insert_ports(host_id, ports):
    Port.query.filter_by(host_id=host_id).delete()
    for port in ports:
        p = Port(
            host_id=host_id,
            port=port["port"],
            protocol=port["protocol"],
            state=port["state"],
            service=port.get("service"),
            product=port.get("product"),
            version=port.get("version"),
        )
        db.session.add(p)


def log_change(mac, change_type, old_ip=None, new_ip=None):
    log = ChangeLog(mac=mac, old_ip=old_ip, new_ip=new_ip, change_type=change_type)
    db.session.add(log)


def insert_or_update_host(mac, ip=None, vendor=None, hostname=None, os_name=None):
    host = Host.query.filter_by(mac=mac).first()
    is_new = False
    ip_changed = False

    if not host:
        host = Host(mac=mac)
        is_new = True
        log_change(mac=mac, change_type="new", new_ip=ip)
    else:
        if ip and ip != host.ip:
            ip_changed = True
            log_change(mac=mac, change_type="ip_change", old_ip=host.ip, new_ip=ip)

    host.ip = ip
    host.vendor = vendor
    host.hostname = hostname
    host.os = os_name
    host.last_seen = datetime.utcnow()

    if is_new:
        db.session.add(host)

    db.session.flush()  # get host.id without committing — caller commits the full transaction
    return is_new, ip_changed, host.id


def update_host_status(mac: str, online: bool, offline_threshold: int = 3) -> None:
    """Mark a host online (resetting miss counter) or increment its miss counter.

    A host is only marked offline once consecutive_misses reaches offline_threshold,
    preventing flapping from intermittent ARP resolution failures.
    """
    host = Host.query.filter_by(mac=mac).first()
    if not host:
        return
    if online:
        host.consecutive_misses = 0
        host.status = "online"
    else:
        host.consecutive_misses += 1
        if host.consecutive_misses >= offline_threshold:
            host.status = "offline"
    db.session.commit()
