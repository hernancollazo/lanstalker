from db import ChangeLog, Host, db, insert_or_update_host, update_host_status


def test_insert_or_update_host_creates_new_host_and_changelog():
    is_new, ip_changed, host_id = insert_or_update_host(
        mac="AA:BB:CC:DD:EE:01",
        ip="192.168.1.10",
        vendor="Acme",
        hostname="printer",
        os_name="Linux",
    )
    db.session.commit()

    assert is_new is True
    assert ip_changed is False
    host = db.session.get(Host, host_id)
    assert host.ip == "192.168.1.10"
    changelog = ChangeLog.query.filter_by(mac="AA:BB:CC:DD:EE:01").one()
    assert changelog.change_type == "new"
    assert changelog.new_ip == "192.168.1.10"


def test_insert_or_update_host_detects_ip_change():
    insert_or_update_host(mac="AA:BB:CC:DD:EE:02", ip="192.168.1.20")
    db.session.commit()

    is_new, ip_changed, _ = insert_or_update_host(
        mac="AA:BB:CC:DD:EE:02", ip="192.168.1.21"
    )
    db.session.commit()

    assert is_new is False
    assert ip_changed is True
    changelog = ChangeLog.query.filter_by(
        mac="AA:BB:CC:DD:EE:02", change_type="ip_change"
    ).one()
    assert changelog.old_ip == "192.168.1.20"
    assert changelog.new_ip == "192.168.1.21"


def test_update_host_status_respects_offline_threshold():
    insert_or_update_host(mac="AA:BB:CC:DD:EE:03", ip="192.168.1.30")
    db.session.commit()
    update_host_status("AA:BB:CC:DD:EE:03", True)

    update_host_status("AA:BB:CC:DD:EE:03", False, offline_threshold=3)
    update_host_status("AA:BB:CC:DD:EE:03", False, offline_threshold=3)
    host = Host.query.filter_by(mac="AA:BB:CC:DD:EE:03").one()
    assert host.consecutive_misses == 2
    assert host.status == "online"

    update_host_status("AA:BB:CC:DD:EE:03", False, offline_threshold=3)
    host = Host.query.filter_by(mac="AA:BB:CC:DD:EE:03").one()
    assert host.consecutive_misses == 3
    assert host.status == "offline"

    update_host_status("AA:BB:CC:DD:EE:03", True)
    host = Host.query.filter_by(mac="AA:BB:CC:DD:EE:03").one()
    assert host.consecutive_misses == 0
    assert host.status == "online"
