import nmap
import os

def run_basic_scan(target, xml_output_path):
    """
    Runs a basic Nmap scan:
        - All TCP ports
        - Service/version detection
        - Reasonable speed
        - XML output for parsing
    """
    nm = nmap.PortScanner()
    args = "-p- -sV -T4"
    print(f"[DEBUG] Nmap args: {args}")
    nm.scan(hosts=target, arguments=args)
    xml_data = nm.get_nmap_last_output()
    os.makedirs(os.path.dirname(xml_output_path), exist_ok=True)
    with open(xml_output_path, "wb") as f:
        f.write(xml_data)
    
def run_vuln_scan(target, xml_output_path):
    """
    Runs Nmap with vulnerability scripts.
    """
    nm = nmap.PortScanner()
    args = "-sV --script vuln -T4"
    print(f"[DEBUG] Nmap vuln args: {args}")
    nm.scan(hosts = target, arguments = args)
    xml_data = nm.get_nmap_last_output()
    os.makedirs(os.path.dirname(xml_output_path), exist_ok = True)
    with open(xml_output_path, "wb") as f:
        f.write(xml_data)