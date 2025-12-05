# Automated Vulnerability Scanner
An automated vulnerability scanning tool built in Python, designed to streamline reconnaissance and vulnerability assessment by orchestrating Nmap scans, parsing results, and generating a clean HTML security report.
Supports full port scanning, service enumeration, version detection, and optional vulnerability script execution.

# Features
1. Full TCP port scan using Nmap (-p-)
2. Service & version detection (-sV)
3. Optional Nmap vulnerability script execution (--script vuln)
4. Automatic XML result parsing
5. Professional HTML report generation
6. CLI interface with flexible options
7. Modular and extensible architecture

# Project Structure
```
|-scanner/
| |-nmap_scanner.py
| |-result_parser.py
| |-report_generator.py
|-outputs/
|-reports/
|-main.py
|-requirements.txt
```
# Installation & Requirements
- Python (3.8+)
- Nmap (Installed & added to PATH)
- OS (Windows/ Linux/ MacOS)

# Install dependencies
```
pip install -r requirements.txt
```

# Verify Nmap installation
```
nmap --version
```

# Usage
### Basic scan
```
python main.py --target <IP>
```
### Scan with vulnerability scripts
```
python main.py --target <IP> --vuln
```
### Output to custom folders
```
python main.py --target <IP> --output-dir raw --report-dir reports
```

# Output Example
After running a scan, a report is generated under:
```
reports/<target>_<timestamp>_report.html
```
Report contents:
- Target and scan timestamp
- Host details
- Open ports
- Service versions
- Vulnerablities (if detected)
- Raw Nmap script outputs

# Legal & Etical Notice
This tool is intended only for authorized penetration testing, training labs, and research.
Do NOT scan systems without explicit permission. Unauthorized scanning is illegal and punishable by law.hical Notice
