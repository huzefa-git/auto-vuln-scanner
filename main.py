import argparse
import os
from datetime import datetime

from scanner.nmap_scanner import run_basic_scan, run_vuln_scan
from scanner.result_parser import parse_nmap_xml
from scanner.report_generator import generate_html_report

def parse_args():
    parser = argparse.ArgumentParser(
        description = "Automated Vulnerability Scanner (Nmap-based)"
    )
    parser.add_argument(
        "--target",
        required = True,
        help = "Target IP / hostname / CIDR (e.g. 10.10.11.87 or 192.168.1.0/24)",   
    )
    parser.add_argument(
        "--vuln",
        action = "store_true",
        help = "Run Nmap vulnerability scripts (--script vuln)"
    )
    parser.add_argument(
        "--web",
        action = "store_true",
        help = "Run extra HTTP/HTTPS focused checks (on ports 80,443,8080 etc)"
    )
    parser.add_argument(
        "--output-dir",
        default = "outputs",
        help = "Directory to store raw Nmap output (default: outputs)",
    )
    parser.add_argument(
        "--report-dir",
        default = "reports",
        help = "Directory to store reports (defaults: reports)",
    )
    return parser.parse_args()

def ensure_dirs(*dirs):
    for d in dirs:
        os.makedirs(d, exist_ok=True)

def main():
    args = parse_args()
    ensure_dirs(args.output_dir, args.report_dir)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"{args.target.replace('/','_')}_{timestamp}"
    nmap_xml_path = os.path.join(args.output_dir, f"{base_name}_nmap.xml")
    print(f"[+] Running basic Nmap scan against {args.target} ...")
    run_basic_scan(args.target, nmap_xml_path)
    vuln_xml_path = None
    if args.vuln:
        vuln_xml_path = os.path.join(args.output_dir, f"{base_name}_namp_vuln.xml")
        print(f"[+] Running Nmap vulnerability scripts against {args.target}")
        run_vuln_scan(args.target, vuln_xml_path)
    print("[+] Parsing Nmap XML results ...")
    scan_data = parse_nmap_xml(nmap_xml_path, vuln_xml_path)
    report_path = os.path.join(args.report_dir, f"{base_name}_report.html")
    print(f"[+] Generating HTML report: {report_path}")
    generate_html_report(scan_data, report_path)

    print("\n[+] Scan complete!")
    print(f"    Raw Nmap: {nmap_xml_path}")
    if vuln_xml_path:
        print(f"    Vuln XML: {vuln_xml_path}")
    print(f"    Report: {report_path}")

if __name__=="__main__":
    main()