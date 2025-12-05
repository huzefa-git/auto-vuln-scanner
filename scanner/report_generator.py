from datetime import datetime
import html


def generate_html_report(scan_data, output_path):
    html_content = []
    html_content.append("<html><head><meta charset='utf-8'>")
    html_content.append("<title>Automated Vulnerability Scan Report</title>")
    html_content.append("<style>")
    html_content.append("body { font-family: Arial, sans-serif; }")
    html_content.append("table { border-collapse: collapse; width: 100%; margin-bottom: 20px; }")
    html_content.append("th, td { border: 1px solid #ccc; padding: 6px; font-size: 13px; }")
    html_content.append("th { background: #f0f0f0; }")
    html_content.append(".vuln { background: #ffe5e5; }")
    html_content.append("</style></head><body>")

    html_content.append("<h1>Automated Vulnerability Scan Report</h1>")
    html_content.append(f"<p><b>Generated:</b> {datetime.now()}</p>")

    target = scan_data.get("target") or "N/A"
    html_content.append(f"<p><b>Target:</b> {html.escape(str(target))}</p>")
    html_content.append("<hr>")

    hosts = scan_data.get("hosts") or []
    if not hosts:
        html_content.append("<p><i>No hosts found in scan results.</i></p>")
    else:
        for host in hosts:
            ip = host.get("ip") or ""
            hostname = host.get("hostname") or ""
            html_content.append(f"<h2>Host: {html.escape(ip)} ({html.escape(hostname)})</h2>")

            ports = host.get("ports") or []
            if not ports:
                html_content.append("<p><i>No ports information available for this host.</i></p>")
                continue

            html_content.append("<table>")
            html_content.append(
                "<tr>"
                "<th>Port</th>"
                "<th>Protocol</th>"
                "<th>State</th>"
                "<th>Service</th>"
                "<th>Product</th>"
                "<th>Version</th>"
                "<th>Findings</th>"
                "</tr>"
            )

            for port in sorted(ports, key=lambda x: x.get("port", 0)):
                port_num = port.get("port", "")
                proto = port.get("protocol") or ""
                state = port.get("state") or ""
                service = port.get("service") or ""
                product = port.get("product") or ""
                version = port.get("version") or ""

                vulns = port.get("vulns") or []
                has_vuln = len(vulns) > 0
                tr_class = " class='vuln'" if has_vuln else ""

                html_content.append(
                    f"<tr{tr_class}>"
                    f"<td>{port_num}</td>"
                    f"<td>{html.escape(str(proto))}</td>"
                    f"<td>{html.escape(str(state))}</td>"
                    f"<td>{html.escape(str(service))}</td>"
                    f"<td>{html.escape(str(product))}</td>"
                    f"<td>{html.escape(str(version))}</td>"
                    f"<td>"
                )

                if has_vuln:
                    for v in vulns:
                        vid = v.get("id") or ""
                        output = v.get("output") or ""
                        html_content.append(
                            f"<b>{html.escape(str(vid))}</b><br>"
                            f"<pre>{html.escape(str(output))}</pre><hr>"
                        )
                else:
                    html_content.append("No Nmap script findings")

                html_content.append("</td></tr>")

            html_content.append("</table>")

    html_content.append("</body></html>")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(html_content))
