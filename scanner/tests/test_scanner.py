from scanner import parse_nmap_xml


def test_parse_nmap_xml_extracts_up_host(fixture_path):
    hosts = parse_nmap_xml(fixture_path("sample_scan.xml"))

    assert len(hosts) == 1
    host = hosts[0]
    assert host["ip"] == "192.168.1.10"
    assert host["mac"] == "AA:BB:CC:DD:EE:01"
    assert host["vendor"] == "Acme Corp"
    assert host["hostname"] == "printer.local"
    assert host["os"] == "Linux 5.X"
    assert host["ports"] == [
        {
            "port": 80,
            "protocol": "tcp",
            "state": "open",
            "service": "http",
            "product": "nginx",
            "version": "1.18.0",
        }
    ]


def test_parse_nmap_xml_excludes_down_hosts(fixture_path):
    hosts = parse_nmap_xml(fixture_path("sample_scan.xml"))

    ips = [h["ip"] for h in hosts]
    assert "192.168.1.99" not in ips
