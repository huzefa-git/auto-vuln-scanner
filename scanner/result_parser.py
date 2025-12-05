import xml.etree.ElementTree as ET

def parse_nmap_xml(nmap_xml_path, vuln_xml_path = None):
    """
    Returns a dictionary like:
    {
        "target": "...",
        "hosts": [
            {
                "ip": "...",
                "hostname": "...",
                "ports": [
                    {
                        "port": 80,
                        "protocol": "tcp",
                        "state": "open",
                        "service": "http",
                        "product": "Apache httpd",
                        "version": "2.4.41",
                        "vulns": [
                            {"id": "CVE-XXXX-YYYY", "description": "...", "output": "..."}
                        ]
                    }, ...
                ]
            }, ...
        ]
    }
    """
    data = {
        "target": None,
        "hosts": []
    }
    tree = ET.parse(nmap_xml_path)
    root = tree.getroot()
    data["target"] = root.attrib.get("args", "")

    for host in root.findall("host"):
        addr_elem = host.find("address")
        if addr_elem is None:
            continue
        ip = addr_elem.attrib.get("addr", "")

        hostname_elem = host.find("hostnames/hostname")
        hostname = hostname_elem.attrib.get("name") if hostname_elem is not None else ""
        host_info = {
            "ip": ip,
            "hostname": hostname,
            "ports": []
        }
        for port in host.findall("ports/port"):
            portid = int(port.attrib.get("portid", 0))
            proto = port.attrib.get("protocol", "")
            state_elem = port.find("state")
            service_elem = port.find("service")
            state = state_elem.attrib.get("state") if state_elem is not None else ""
            service_name = service_elem.attrib.get("name") if service_elem is not None else ""
            product = service_elem.attrib.get("product") if service_elem is not None else ""
            version = service_elem.attrib.get("version") if service_elem is not None else ""
            port_info = {
                "port": portid,
                "protocol": proto,
                "state": state,
                "service": service_name,
                "product": product,
                "version": version,
                "vulns": []
            }
            host_info["ports"].append(port_info)
        data["hosts"].append(host_info)
    
    if vuln_xml_path:
        _merge_vuln_results(data, vuln_xml_path)
    
    return data

def _merge_vuln_results(data, vuln_xml_path):
    """
    Parse vuln scan XML and attach script outputs to corresponding ports.
    For now, we just attach script outputs as text without mapping to specific CVEs.
    """
    tree = ET.parse(vuln_xml_path)
    root = tree.getroot()
    vuln_hosts = root.findall("host")

    for vh in vuln_hosts:
        addr_elem = vh.find("address")
        if addr_elem is None:
            continue
        ip = addr_elem.attrib.get("addr", "")
        host_dict = next((h for h in data["hosts"] if h["ip"] == ip), None)
        if not host_dict:
            continue
        for port in vh.findall("ports/port"):
            portid = int(port.attrib.get("portid",0))
            proto = port.attrib.get("protocol", "")
            port_dict = next(
                (p for p in host_dict["ports"] if p["port"] == portid and p["protocol"] == proto),
                None
            )
            if not port_dict:
                continue
            for script in port.findall("script"):
                script_id = script.attrib.get("id", "")
                output = script.attrib.get("output", "")

                port_dict["vulns"].append({
                    "id": script_id,
                    "description": f"Result from Nmap script {script_id}",
                    "output": output
                })