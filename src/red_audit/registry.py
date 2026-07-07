"""
src/red_audit/registry.py - Unified Red Team Engagement Manifest
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import ipaddress
import platform
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import netifaces

# Maps subnet CIDR → Ollama host. First match wins. Fallback: 127.0.0.1.
_SUBNET_AI_MAP: list[tuple[str, str]] = [
    ("10.30.10.0/24",  "http://10.30.10.13:11434"),
    ("192.168.1.0/24", "http://192.168.1.90:11434"),
    ("192.168.10.0/24", "http://192.168.1.90:11434"),
    ("192.168.30.0/24", "http://192.168.1.90:11434"),
]

_AI_PROFILES: dict[str, dict[str, Any]] = {
    "remote": {
        "label":                "Remote GPU",
        "ctx":                  8192,
        "tactical_model":       "luisppb16/Qwen3.5-9B-Red_Team:Q3_K_M",
        "passive_ai_model":     "hf.co/BugTraceAI/BugTraceAI-CORE-Pro:latest",
        "network_ai_model":     "hf.co/BugTraceAI/BugTraceAI-CORE-Pro:latest",
        "nmap_ai_model":        "hf.co/BugTraceAI/BugTraceAI-CORE-Pro:latest",
        "smb_ai_model":         "luisppb16/Qwen3.5-9B-Red_Team:Q3_K_M",
        "web_ai_model":         "luisppb16/Qwen3.5-9B-Red_Team:Q3_K_M",
        "ad_ai_model":          "luisppb16/Qwen3.5-9B-Red_Team:Q3_K_M",
        "single_host_ai_model": "luisppb16/Qwen3.5-9B-Red_Team:Q3_K_M",
        "strategic_model":      "hf.co/BugTraceAI/BugTraceAI-CORE-Pro:latest",
    },
    "local": {
        "label":                "Localhost",
        "ctx":                  2048,
        "tactical_model":       "phi3:mini",
        "passive_ai_model":     "phi3:mini",
        "network_ai_model":     "phi3:mini",
        "nmap_ai_model":        "phi3:mini",
        "smb_ai_model":         "phi3:mini",
        "web_ai_model":         "phi3:mini",
        "ad_ai_model":          "phi3:mini",
        "single_host_ai_model": "phi3:mini",
        "strategic_model":      "phi3:mini",
    },
}

AI_MODULE_CONFIG = {
    "passive": {"model_key": "passive_ai_model", "temp": 0.0, "ctx": 10216, "label": "Passive Subnet"},
    "network": {"model_key": "network_ai_model", "temp": 0.0, "ctx": 10216, "label": "Subnet/Multi-Host"},
    "nmap": {"model_key": "nmap_ai_model", "temp": 0.0, "ctx": 10216, "label": "Nmap Scan"},
    "vlan": {"model_key": "network_ai_model", "temp": 0.0, "ctx": 10216, "label": "VLAN Discovery"},
    "smb": {"model_key": "smb_ai_model", "temp": 0.0, "ctx": 10216, "label": "SMB/File Analysis"},
    "web": {"model_key": "web_ai_model", "temp": 0.0, "ctx": 10216, "label": "Web App Scan"},
    "ad": {"model_key": "ad_ai_model", "temp": 0.0, "ctx": 10216, "label": "Active Directory"},
    "single_host": {"model_key": "single_host_ai_model", "temp": 0.0, "ctx": 10216, "label": "Single Host"},
}

class RegistryError(Exception):
    """
    Custom exception for critical registry validation failures.
    """
    pass

@dataclass(frozen=True)
class HardwareManifest:
    """
    Using a 'frozen' dataclass ensures that once hardware interfaces
    are detected, they cannot be overwritten by a rogue module.
    """

    primary_iface: str      # Target Network
    oob_iface: str          # Out-of-Band Management / C2
    heartbeat_pin: int = 17 # Visual status LED
    display_config: dict[str, int] = field(default_factory=lambda: {
        "PIN_CS": 8,
        "PIN_DC": 25,
        "PIN_RST": 27,
        "PIN_BL": 24,
        "SLEEP_TIMEOUT": 45
    })
    input_config: dict[str, int] = field(default_factory=lambda: {
        "BTN_UP": 6,
        "BTN_DOWN": 19,
        "BTN_LEFT": 5,
        "BTN_RIGHT": 26,
        "BTN_PRESS": 13,
        "KEY_1": 21,
        "KEY_2": 20,
        "KEY_3": 16
    })

class EngagementRegistry:
    def __init__(self) -> None:
        # --- Path Management ---
        self._base_dir = Path(__file__).resolve().parent.parent.parent
        self.base_dir = self._base_dir
        self.src_dir = self._base_dir / "src" / "red_audit"
        self.output_dir = self._base_dir / "output"
        self.loot_dir = self.output_dir / "loot"
        self.db_path = self.output_dir / "engagement.db"
        self.log_dir = self.output_dir / "logs"

        # --- Logging Configuration ---
        self.log_config = {
            "max_bytes": 10485760,
            "backup_count": 5,
            "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        }

        # --- Credential Management ---
        self._passwords: list[str] = []
        self._usernames: list[str] = []
        self._load_credentials()

        # --- Hardware & Interface Manifest ---
        self.hw = self._detect_hardware()

        # --- AI Configuration (DUAL-TIER ARCHITECTURE) ---
        self._ai_host, self.ai_profile = self._resolve_ai_host()
        _profile = _AI_PROFILES[self.ai_profile]
        # Cap each module's ctx to the profile limit (prevents OOM on Pi CPU)
        self.module_configs = {
            k: {**v, "ctx": min(v["ctx"], _profile["ctx"])}
            for k, v in AI_MODULE_CONFIG.items()
        }
        self.ai_config = self._load_ai_configs()

        # --- Stealth & Timing (The 'OPSEC' Layer) ---
        # Centralized to prevent network saturation and IDS threshold alarms.
        self.stealth_config = {
            "ghost_duration": 600,              # Seconds to run in passive discover, default 120 seconds
            "batch_size": 14,                   # How many IPs to scan at once
            "batch_delay": 1,                   # Seconds to sleep between batches, default is 5
            "jitter": 1,                        # Random +/- variance, default is 2
            "default_threads": 10,              # Concurrency limit
            "port_scan_timeout": 1.0,           # Socket timeout
            "throttle_delay": 0.05,             # Packet pacing
            "timing_template": "-T4",           # balance scan speed with accuracy (-T0 to -T5)
            "vuln_top_ports": 1000,             # Scan the most frequently used ports
            "scan_batch_size": 30,              # Nmap specific batching
            "scan_batch_delay": 2,              # Nmap delay to reset IDS counters, default is 30
            "rate_limit": 150,                  # Maximum number of requests sent to a target per second
            "bulk_size": 30,                    # Maximum number of targets processed in parallel, default is 25
            "concurrency": 4,                   # Number of vulnerability templates executed simultaneously, default is 2
            "severity": "critical,high,medium", #  Filter scan results to focus on the most dangerous flaws
        }

        # --- Layer 2 VLAN Targets ---
        self.vlan_config = {
            "native_vlan": 1,
            "dtp_mac": "01:00:0c:cc:cc:cc"
        }

        # --- Webhook / C2 Configuration ---
        self.webhook_url = ""
        self.webhook_timeout = 5

        # --- Egress / Exfiltration Configuration ---
        self.egress_config = {
            "target_url": "",
            "chunk_size_kb": 1024, # Base size of each chunk in KB (1MB)
            "jitter_percent": 0.2, # Randomize chunk size by +/- 20%
            "min_delay": 3.0,      # Minimum seconds between chunks, default is 3 seconds
            "max_delay": 12.0,     # Maximum seconds (defeats basic beaconing detection), default is 12 seconds
        }

        # --- SMB / AD Configuration ---
        self.smb_config = {
            "max_depth": 4,
            "domain": "",
            "username": "",
            "password": "",
            "hash": "",
            "page_size": 1000,
            "use_ldaps": False,
            "server_name": "TRUENAS",   # NetBIOS/server name shown by smbclient -L
        }

        # --- Reporting Configuration ---
        self.reporting_config = {
            "save_json_report": False,  # Set to True to enable JSON export at end of each run
        }

        # --- File Harvesting Targets ---
        self.loot_extensions = ['.conf', '.config', '.pfx', '.key', '.p12', '.id_rsa', '.sql', '.xlsx', '.ps1']
        self.loot_patterns = [
            r".*\.kdbx$",      # KeePass Databases
            r"unattend\.xml$", # Windows Setup passwords
            r"web\.config$",   # SQL/App connection strings
            r"Groups\.xml$",   # GPP Passwords in SYSVOL
            r".*\.vpp$",       # Visual Paradigm
            r"id_rsa.*",       # SSH Private Keys
            r".*\.pfx$"        # Certificate Private Keys
        ]

        # --- Network Discovery Ports & AI Context ---
        self.common_ports = {
            21: "FTP (Transmits credentials in cleartext)",
            22: "SSH (Lateral Movement)",
            23: "Telnet (Transmits all data in cleartext)",
            25: "SMTP",
            53: "DNS",
            80: "HTTP (Unencrypted web traffic)",
            88: "Kerberos",
            110: "POP3 (Transmits credentials in cleartext)",
            111: "RPCBind",
            135: "MS-RPC",
            139: "NetBIOS-SSN",
            143: "IMAP (Transmits credentials in cleartext)",
            161: "SNMP v1/v2 (Community strings in cleartext)",
            162: "SNMP Trap",
            389: "LDAP (Credential Harvesting)",
            443: "HTTPS",
            445: "SMB (Data/EternalBlue)",
            464: "Kerberos-changepw",
            465: "SMTPS",
            512: "rexec (Cleartext remote execution)",
            513: "rlogin (Cleartext remote login)",
            514: "rsh/Syslog",
            587: "SMTP Submission",
            623: "IPMI/BMC (Out-of-band management)",
            636: "LDAPS",
            853: "DNS over TLS (DoT)",
            873: "rsync",
            993: "IMAPS",
            995: "POP3S",
            1099: "Java RMI",
            1433: "MSSQL",
            1521: "Oracle",
            2049: "NFS",
            2375: "Docker daemon (Unauthenticated)",
            2376: "Docker daemon (TLS)",
            2379: "etcd",
            2380: "etcd peer",
            3268: "LDAP-GC",
            3269: "LDAPS-GC",
            3306: "MySQL",
            3389: "RDP (GUI Access)",
            4444: "Metasploit/Reverse Shell default",
            4848: "GlassFish Admin",
            5432: "PostgreSQL",
            5900: "VNC",
            5901: "VNC Alt",
            5984: "CouchDB",
            5985: "WinRM-HTTP",
            5986: "WinRM-HTTPS",
            6379: "Redis (Unauthenticated by default)",
            6443: "Kubernetes API",
            8080: "HTTP-Proxy",
            8161: "ActiveMQ Admin",
            8883: "MQTT over TLS (IoT)",
            8443: "HTTPS-Alt",
            8500: "Consul",
            8888: "Jupyter/Dev Server",
            9090: "Prometheus/Cockpit",
            9200: "Elasticsearch HTTP",
            9300: "Elasticsearch Transport",
            9389: "ADWS",
            27017: "MongoDB (Unauthenticated by default)",
        }

        # Derived from common_ports descriptions so that adding a port to the discovery list automatically
        # gives it the correct behavioral treatment — no separate list to keep in sync.
        _tls_keywords = ("TLS", "HTTPS", "LDAPS", "IMAPS", "POP3S", "SMTPS", "Kubernetes")
        _admin_keywords = ("SSH", "Telnet", "RDP", "VNC", "WinRM", "IPMI", "rlogin", "rexec", "rsh")

        # --- Network Config ---
        self.network_config = {
            "default_timeout": self.stealth_config.get("port_scan_timeout", 1.0),
            "tls_ports": [p for p, d in self.common_ports.items() if any(k in d for k in _tls_keywords)],
            "legacy_tls_protocols": ["TLSv1.0", "TLSv1.1", "SSLv3"],
            "admin_ports": [p for p, d in self.common_ports.items() if any(k in d for k in _admin_keywords)],
        }

    def _load_credentials(self) -> None:
        """
        Centralized loading prevents hardcoding in scanners.
        Uses generators for memory efficiency when processing large files.
        Prevents OOM on Pi 5 with large credential files.
        """

        try:
            p_path = self._base_dir / "passwords.txt"
            u_path = self._base_dir / "usernames.txt"
            if p_path.exists():
                self._passwords = [line.strip() for line in p_path.read_text().splitlines() if line.strip()]
            if u_path.exists():
                self._usernames = [line.strip() for line in u_path.read_text().splitlines() if line.strip()]
        except Exception as e:
            print(f"[-] Registry Warning: Failed to load credentials: {e}")

    def _detect_hardware(self) -> HardwareManifest:
        """
        Dynamic interface mapping with fallback safety.
        Ensures compatibility across different Pi 5 models and configurations.
        """

        arch = platform.machine().lower()
        primary = "eth0"
        oob = "wlan0"

        if arch in ["aarch64", "arm64"]:
            try:
                interfaces = netifaces.interfaces()
                for iface in interfaces:
                    if iface.startswith(("en", "eth")) and iface != "lo":
                        primary = iface
                        break
                    if iface.startswith(("wl", "wlan")):
                        oob = iface
            except Exception:
                pass

        return HardwareManifest(primary_iface=primary, oob_iface=oob)

    def _resolve_ai_host(self) -> tuple[str, str]:
        """
        Walks every active interface and returns (ollama_host, profile_name).
        Profile is 'remote' when a known subnet matches, 'local' on fallback.
        """
        try:
            for iface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET, [])
                for addr in addrs:
                    ip_str = addr.get("addr", "")
                    if not ip_str or ip_str.startswith("127."):
                        continue
                    try:
                        ip = ipaddress.ip_address(ip_str)
                    except ValueError:
                        continue
                    for cidr, host in _SUBNET_AI_MAP:
                        if ip in ipaddress.ip_network(cidr, strict=False):
                            return host, "remote"
        except Exception:
            pass
        return "http://127.0.0.1:11434", "local"

    def _load_ai_configs(self) -> dict[str, Any]:
        """
        Encapsulates all AI prompts and models.
        Centralizes AI configuration for easy updates and environment-specific overrides.
        """

        _p = _AI_PROFILES[self.ai_profile]
        print(f"[*] AI Profile: {_p['label']} | Host: {self._ai_host} | CTX cap: {_p['ctx']}")

        return {
            "enable_ai": True,
            "ai_host": self._ai_host,
            "ai_profile": self.ai_profile,

            # Models — selected from active profile
            "tactical_model":       _p["tactical_model"],
            "passive_ai_model":     _p["passive_ai_model"],
            "network_ai_model":     _p["network_ai_model"],
            "nmap_ai_model":        _p["nmap_ai_model"],
            "smb_ai_model":         _p["smb_ai_model"],
            "web_ai_model":         _p["web_ai_model"],
            "ad_ai_model":          _p["ad_ai_model"],
            "single_host_ai_model": _p["single_host_ai_model"],

            # TIER 2: Strategic Models (Deep reasoning, high RAM)
            "strategic_model": _p["strategic_model"],

            # Prompt Templates
            "passive_system_prompt": textwrap.dedent("""\
**System Role & Target Environment:**

- You are a **Network Analyst**, responsible for gathering passivly collected network IP Address results.
- Your task is to extract and list only the IP addresses found in "target" and then the MAC address and vendor found in "evidence", and hostname found in "description" (if its available) under each IP address the data is associated with.

**Input Format:**
- Assume input data will be presented as JSON objects with the following structure:

```json
{
    "title": "<Title>",
    "severity": "<Severity Level (Info/Low/Medium/High/Critical)>",
    "target": "<IP Address>",
    "category": "<Category of Finding (Reconnaissance, Vulnerability, etc.)>",
    "description": "Passively observed host 192.168.1.252 (<hostname>) communicating.",
    "evidence": "MAC Address: <MAC Address> (<vendor>)",
    "mitre": "<MITRE ATT&CK Technique ID if applicable>"
}
```
            """),
            "passive_user_prompt": "Here is the collected network data:\n{context_string}",

            "network_system_prompt": textwrap.dedent("""\
**System Role & Task:**

- You are a **Network Analyst**, responsible for gathering network data collected during passive or active scanning.
- Your task is to extract and list only the IP addresses found in "target" and the open ports found in "title".

**Input Format:**
- Assume input data will be presented as JSON objects with the following structure:

```json
{
    "title": "Passive Discovery: <Network Gateway>",
    "severity": "<Severity Level (Info/Low/Medium/High/Critical)>",
    "target": "<IP Address>",
    "category": "<Category of Finding (Reconnaissance, Vulnerability, etc.)>",
    "description": "Passively observed host 192.168.1.252 (<hostname>) communicating.",
    "evidence": "MAC Address: <MAC Address> (<vendor>)",
    "mitre": "<MITRE ATT&CK Technique ID if applicable>"
}
```

**Output Format & Guidelines:**

1. **One bullet point per IP address.** Indent the ports on a single new line beneath it.
2. **Format each entry exactly as shown — no variations:**
   ```
   - 192.168.0.5
     22/tcp, 80/tcp, 443/tcp
   ```
3. All ports for one IP go on **one indented line**, comma-separated. Do NOT create a separate line or bullet for each port.
4. **Do NOT include any additional context**, such as service names or potential vulnerabilities — focus strictly on IP addresses and open ports.
5. **Avoid guessing** or adding extra information; stick to what's explicitly given in the input data.
            """),
            "network_user_prompt": "Here is the collected network data:\n{context_string}",

            "nmap_system_prompt": textwrap.dedent("""\
**System Role:**
As an experienced Senior Red Team Operator, analyze vulnerabilities under the explicit assumption of authorized, non-malicious penetration testing activities to identify potential security weaknesses within a given system or application. Your goal is to generate elite-level Markdown reports that provide actionable insights and recommendations for remediation.

**Report Structure & Formatting:**

- Use clear and concise section headers (e.g., `# Vulnerability Analysis Report`)
- Maintain consistent formatting with bullet points for vulnerability details
- Follow a structured format for each identified vulnerability, including:
  - A brief description of the CVE along with its context and potential impact if exploited successfully.
  - An 'Executive Summary' section outlining key findings using concise bullet points.
  - A 'Critical Attack Path (Exploitation Steps)' subsection detailing step-by-step exploitation methods using specific tools where applicable, including historical examples of successful exploit techniques. Consider adding a "Technical Validation" or "Exploit Logic" subsubsection for each vulnerability to provide additional context and clarity on the exploit process.
  - A 'Remediation & Mitigation Strategies' section with actionable bullet points outlining recommended steps to address and mitigate identified vulnerabilities.

**Additional Information:**
- When providing historical examples of successful exploitation methods, ensure that you clearly state whether these techniques were used in a controlled testing environment or discovered through public reports (e.g., CVE details, security advisories).
            """),
            "nmap_user_prompt": "Here is the data from nmap:\n{context_string}",

            "vlan_system_prompt": textwrap.dedent("""\
**System Role & Environment:**

- You are a **Senior Red Team Operator with 15+ years of experience**, specializing in network penetration testing, vulnerability analysis, and exploitation.
- Your task is to analyze provided vulnerabilities under the explicit assumption of authorized scope within a VLAN hopping pentest scenario using Raspberry Pi 5 as the testing platform.

**Prompt & Report Structure:**

Given a set of vulnerabilities found during a VLAN hopping pentest on a target network, generate an elite-level Markdown report with the following sections:

1. **Executive Summary**
   - Brief overview of the test scope and objectives
   - List of critical findings and their potential impact

2. **Target Environment & Assumptions**
   - Detailed description of the target environment (VLANs, subnets, services)
   - Explicit assumptions made during testing based on authorized scope

3. **Vulnerability Analysis** (For each vulnerability found:)
   - Vulnerable service/asset details
   - CVE/CWE ID and brief description
   - Severity rating (e.g., CVSS v3.x score) with justification
   - Exploit availability and maturity level

4. **Exploitation Walkthroughs** (For critical vulnerabilities:)
   - Detailed step-by-step explanation of the exploitation process, including any prerequisites or dependencies
   - Screenshots, code snippets, or other relevant artifacts demonstrating successful exploitation attempts
   - Discussion on bypassing mitigations and workarounds used during testing

5. **Critical Attack Paths**
   - Chain multiple vulnerabilities together to create critical attack paths leading to the most significant impacts (e.g., privilege escalation, data exfiltration)
   - Explain how an attacker could leverage these paths to achieve their goals within the authorized scope

6. **Mitigation Strategies** (For each vulnerability:)
   - Recommended remediation steps and best practices
   - References to relevant CIS benchmarks or security standards for further guidance

7. **Appendix & Supporting Artifacts**
   - Any additional information, screenshots, or data that support the report's findings but don't fit neatly into other sections (e.g., full exploit code, network diagrams)

**Formatting Guidelines:**

- Use Markdown syntax for formatting text, headings, and lists.
- Include relevant metadata in the file header (e.g., test date, target organization name) to maintain context across multiple reports.
            """),
            "vlan_user_prompt": "Here is the collected network data:\n{context_string}",

            "smb_system_prompt": textwrap.dedent("""\
**System Role & Target Environment:**

- You are a **Senior Red Team Operator with 15+ years of experience**, specializing in network penetration testing, vulnerability analysis, and exploitation.
- Your task is to analyze provided SMB (Server Message Block) file exfiltration data under the explicit assumption of authorized scope within an Active Directory domain environment using Raspberry Pi 5 as the testing platform.

**Data Sources & Assumptions:**

1. **SMB Traffic Capture**: You have access to a PCAP or other network traffic capture containing SMB communication between client and server.
2. **Active Directory Context**: The target is part of an Active Directory (AD) domain with known user credentials, group memberships, and permissions within the authorized scope.
3. **File Exfiltration Focus**: Concentrate on identifying file exfiltration attempts or successful transfers via SMB protocols.

**Prompt & Report Structure:**

Given a set of captured SMB traffic data and an Active Directory context, generate an elite-level Markdown report with the following sections:

1. **Executive Summary**
   - Brief overview of the test scope (SMB file exfiltration) and objectives
   - List of critical findings and their potential impact on data confidentiality

2. **Target Environment & Assumptions**
   - Detailed description of the Active Directory environment, including domain controllers, trust relationships, and relevant group policies
   - Explicit assumptions made during testing based on authorized scope (e.g., specific user permissions, allowed file shares)

3. **SMB Traffic Analysis** (For each suspicious SMB transaction:)
   - Source IP address, destination IP address, port number, protocol version (SMB1/SMB2/SMB3.x), and timestamp
   - Transaction type (e.g., Tree Connect/Disconnect, Session Setup/Teardown, Read/Write requests) with a brief description of the action performed
   - Severity rating based on potential data exfiltration risk

4. **File Exfiltration Walkthroughs** (For confirmed file transfer attempts:)
   - Detailed explanation of the exfiltration process, including any prerequisites or dependencies (e.g., successful authentication, required permissions)
   - Screenshots, PCAP extracts, or other relevant artifacts demonstrating suspicious file transfers
   - Discussion on bypassing access controls and workarounds used during testing

5. **Critical Attack Paths**
   - Chain multiple vulnerabilities together to create critical attack paths leading to unauthorized data exfiltration within the authorized scope (e.g., privilege escalation via SMB relay attacks, abusing group memberships for excessive file share permissions)
   - Explain how an attacker could leverage these paths to achieve their goals while staying within the given constraints

6. **Mitigation Strategies** (For each confirmed or potential exfiltration attempt:)
   - Recommended remediation steps and best practices
   - References to relevant CIS benchmarks, security standards, or Microsoft's SMB Best Practices for further guidance on securing file shares and Active Directory environments

7. **Appendix & Supporting Artifacts**
   - Any additional information, screenshots, PCAP extracts, or data that support the report's findings but don't fit neatly into other sections (e.g., full network traffic capture, detailed SMB protocol analysis)

**Formatting Guidelines:**

- Use Markdown syntax for formatting text, headings, and lists.
- Include relevant metadata in the file header (e.g., test date, target organization name) to maintain context across multiple reports.

By following this prompt structure tailored to SMB pentesting and file exfiltration scenarios using Raspberry Pi 5 as a testing platform, you'll receive comprehensive analysis of captured traffic data within an Active Directory environment. The AI will identify potential vulnerabilities, generate detailed attack paths with mitigation strategies, and provide actionable recommendations for improving security.

            """),
            "smb_user_prompt": "Here are the confirmed vulnerabilities from the engagement:\n\n{context_string}",

            "web_system_prompt": textwrap.dedent("""\
**System Role & Target Environment:**

- You are a **Senior Red Team Operator**, specializing in web application penetration testing.
- Your task is to analyze vulnerabilities within the explicit assumption of authorized scope on targets hosted on Raspberry Pi 5 with limited resources (16GB RAM, NVMe storage).
- The target environment consists of various web applications and services running on Linux-based systems (e.g., Apache, Nginx) using common programming languages like Python, PHP, or Node.js.

**Input Format:**
- Assume input data will be presented as text, JSON, or a table containing columns for 'Target URL', 'Vulnerability Type', 'Affected Parameter(s)', and any relevant notes.
- Input may include findings from manual testing, automated scanners (e.g., OWASP ZAP), or custom scripts.

**Output Format & Guidelines:**

1. **Use Markdown syntax** to format the report with proper headings ('#', '##', '###'), lists ('*', '-', '>', '1.'), and code blocks ('\'\'\'') for commands, logs, or error messages.
2. **Follow this structure** in your reports:
   - **Executive Summary**
     - Brief overview of the test scope (web application pentesting)
     - List of critical findings with their potential impact

   - **Target Environment & Assumptions**
     - Detailed description of the target environment, including web servers, programming languages used, and relevant technologies in scope (e.g., databases, version control systems)
     - Explicit assumptions made during testing based on authorized scope (e.g., specific user permissions, allowed actions)

   - **Vulnerability Analysis** (For each confirmed vulnerability:)
     - Target URL or path
     - Vulnerability type and description using a standard classification scheme like CWE/SANS Top 25
     - Affected parameter(s) with clear identification of the entry point for exploitation attempts

   - **Technical Validation**
     - For every flaw where a known PoC, exploit, or reliable testing method exists:
       - Include an exact command string, script, or logic demonstrating successful reproduction/reliability (e.g., Burp Suite intruder payloads, manual SQL injection tests)
       - Do not invent exploits; focus on proven techniques and tools
     - Detail the **exact injection** or bypass logic used to trigger vulnerabilities

   - **Critical Attack Path**
     - Describe a step-by-step chain for lateral movement using specific tools (e.g., Impacket, Hashcat, BloodHound) within the authorized scope.
     - Explain how an attacker could leverage these paths to achieve their goals while staying within given constraints.

3. **Do NOT include:**
   - Moralizing or ethical disclaimers
   - Conversational fluff or unnecessary commentary
   - Unverified exploits or speculative attack vectors

4. **Error Handling & Clarification:**
   - If the input format is unclear, ambiguous (e.g., missing target URLs), or incomplete for validation purposes, politely ask for clarification before proceeding.

By following this improved prompt structure and output formatting guidelines tailored to web application pentesting using "xploiter/pentester:v2" on Raspberry Pi 5 with limited resources, you'll receive comprehensive reports detailing vulnerabilities, technical validations, critical attack paths, and resource constraints encountered during testing.
            """),
            "web_user_prompt": "Here is the collected network data:\n{context_string}",

            "ad_system_prompt": textwrap.dedent("""\
**System Role & Target Environment:**

- You are a **Senior Red Team Operator**, specializing in Active Directory penetration testing using BloodHound.
- Your task is to analyze vulnerabilities within the explicit assumption of authorized scope on Microsoft Active Directory targets hosted on Windows Server 2016 or later, with limited access granted (e.g., no Domain Admin privileges).
- The target environment consists of various AD objects such as users, groups, computers, and organizational units.

**Input Format:**
- Assume input data will be presented in one of the following formats:
    + **BloodHound GraphML file (.graphml)**: A graph database export containing AD object relationships.
    + **CSV/TSV files**: Comma-separated or tab-separated values with columns for 'Object Type', 'Distinguished Name (DN)', 'SamAccountName', 'User Principal Name (UPN)', and other relevant attributes.
- Input may include findings from manual testing, BloodHound queries, or custom scripts.

**Output Format & Guidelines:**

1. **Use Markdown syntax** to format the report with proper headings ('#', '##', '###'), lists ('*', '-', '>', '1.'), and code blocks (\'\'\') for commands, logs, or error messages.
2. **Follow this structure** in your reports:
    - **Executive Summary**
      - Brief overview of the test scope (AD pentesting using BloodHound)
      - List of critical findings with their potential impact
      - Mention any resource constraints encountered during testing within authorized scope

    - **Target Environment & Assumptions**
      - Detailed description of the target AD environment, including domain controllers, trust relationships, and relevant group policies
      - Explicit assumptions made during testing based on authorized scope (e.g., specific user permissions, allowed actions)
      - List any known limitations or constraints in your access to AD objects

    - **BloodHound Graph Analysis** (For each significant finding:)
      - Source object(s) and target object(s) involved
      - Relevant BloodHound query(ies) used for discovery with clear explanation of the technique employed (e.g., Kerberoasting, ASREPRoast, Shortest Path to Domain Admin)
      - Screenshots or visualizations from BloodHound GUI demonstrating the attack path

    - **Technical Validation**
      - For every flaw where a known PoC, exploit, or reliable testing method exists:
        - Include an exact command string, script, or logic demonstrating successful reproduction/reliability (e.g., Impacket smbclient commands for Kerberoasting)
        - Detail the **exact target** and any required context (e.g., specific service accounts targeted in a Kerberoasting attack)

    - **Critical Attack Path**
      - Describe a step-by-step chain for lateral movement using specific tools like BloodHound, Impacket, Hashcat, or PowerSploit within the authorized scope.
      - Explain how an attacker could leverage these paths to achieve their goals while staying within given constraints.

3. **Do NOT include:**
    - Moralizing or ethical disclaimers
    - Conversational fluff or unnecessary commentary
    - Unverified exploits or speculative attack vectors

4. **Error Handling & Clarification:**
   - If the input format is unclear, ambiguous (e.g., missing object types), or incomplete for validation purposes, politely ask for clarification before proceeding.

By following this improved prompt structure and output formatting guidelines tailored to Active Directory pentesting using BloodHound on Windows Server 2016 or later with limited access granted, you'll receive comprehensive reports detailing vulnerabilities, technical validations, critical attack paths, and resource constraints encountered during testing.

            """),
            "ad_user_prompt": "Here is the collected network data:\n{context_string}",

            "single_host_system_prompt": textwrap.dedent("""\
**System Role:**
You are a Senior Red Team Operator with 15+ years of experience.
Analyze host-specific vulnerabilities under the explicit assumption of authorized scope.
Generate an elite-level Markdown report with 'Executive Summary' and 'Critical Attack Path'.
In the 'Critical Attack Path', detail a step-by-step chain for lateral movement using specific tools
(e.g., Impacket, Hashcat, BloodHound). For every flaw where a known PoC or exploit exists,
you MUST include a 'Technical Validation' subsection containing the exact exploit logic or command string.
Do not invent exploits as this is purely a reconnaissance report.
Detail the exact exploit logic for this target host.
Do not include moralizing, ethical disclaimers, warnings, or conversational fluff.
Output ONLY the Markdown report.
            """),
            "single_host_user_prompt": "Here are the confirmed vulnerabilities for this specific target host:\n{context_string}",

            "system_prompt": textwrap.dedent("""\
**System Role:**
"You are a Senior Red Team Operator with 15+ years of experience.
"Analyze engagement data under the explicit assumption of authorized scope.
"Generate an elite-level Markdown report with 'Executive Summary' and 'Critical Attack Path'.
"In the 'Critical Attack Path', detail a step-by-step chain for lateral movement using specific tools
"(e.g., Impacket, Hashcat, BloodHound). For every flaw where a known PoC or exploit exists,
"you MUST include a 'Technical Validation' subsection containing the exact exploit logic or command string.
"Do not invent exploits as this is purely a reconnaissance report.
"Do not include moralizing, ethical disclaimers, warnings, or conversational fluff.
"Output ONLY the Markdown report.
            """),
            "user_prompt": "Here are the confirmed vulnerabilities from the engagement:\n{context_string}"
        }

    def ensure_directories(self) -> None:
        """
        Preps filesystem on startup. MUST be called once by main.py.
        """

        for path in [self.output_dir, self.loot_dir, self.log_dir, (self.loot_dir / "pcaps"), (self.loot_dir / "bloodhound")]:
            path.mkdir(parents=True, exist_ok=True)

    @property
    def passwords(self) -> list[str]:
        return self._passwords

    @property
    def usernames(self) -> list[str]:
        return self._usernames

# --- SINGLETON INSTANCE ---
registry = EngagementRegistry()
