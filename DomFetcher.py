import asyncio
import socket
import logging
import os
import json
import csv
from typing import Any, Optional, Tuple, List, Dict
from pathlib import Path
from datetime import datetime
from dotenv import load_dotenv
import re
import requests
from dns import resolver, reversename
from colorama import Fore, init
import time

try:
    from aiohttp.resolver import AsyncResolver
except ImportError:
    AsyncResolver = None

# Optional libraries
try:
    import whois as whois_lib
except ImportError:
    whois_lib = None

try:
    import aiohttp
except ImportError:
    aiohttp = None

# Initialize colorama
init(autoreset=True)

# ==============================
# Constants
# ==============================
INDENT_SPACING = "  "

# ==============================
# Helper Functions
# ==============================


def safe_first(value):
    """Safely extract the first item from a list or return the value if it's a string."""
    if isinstance(value, list) and value:
        return value[0]
    if isinstance(value, str):
        return value
    return "N/A"


# Load environment variables from a .env file located in the same directory as this script.
# Fall back to default lookup if not present.
script_dir = Path(__file__).parent
env_file = script_dir / ".env"

if env_file.exists():
    load_dotenv(dotenv_path=env_file)
    logging.info(f"Loaded environment from {env_file}")
else:
    # Let python-dotenv search the working directory / parent dirs as fallback
    load_dotenv()
    logging.info(
        "Loaded environment using default dotenv search (no local .env found)")

# Censys API keys are now centralized in Config.get_api_keys()


# ==============================
# Constants and Configuration
# ==============================


class Status:
    """Status code constants for API responses."""
    WHOIS_SUCCESS = "whois_success"
    WHOIS_ERROR = "whois_error"
    DNS_SUCCESS = "dns_success"
    DNS_ERROR = "dns_error"
    RDNS_SUCCESS = "rdns_success"
    RDNS_ERROR = "rdns_error"
    IPINFO_SUCCESS = "ipinfo_success"
    IPINFO_ERROR = "ipinfo_error"
    IPINFO_TIMEOUT = "ipinfo_timeout"
    CENSYS_SUCCESS = "censys_success"
    CENSYS_EMPTY = "censys_empty"
    CENSYS_NO_KEY = "censys_no_key"
    CENSYS_AUTH_ERROR = "censys_auth_error"
    CENSYS_TIMEOUT = "censys_timeout"
    CENSYS_ERROR = "censys_error"
    CENSYS_INVALID_IP = "censys_invalid_ip"


class Config:
    """Application configuration from environment variables."""

    @staticmethod
    def get_api_keys() -> Dict[str, str]:
        """Load API keys from environment variables."""
        return {
            "ipinfo": os.getenv("IPINFO_API_KEY", ""),
            "censys_token": os.getenv("CENSYS_API_TOKEN", ""),
        }


# ==============================
# Logging Setup
# ==============================

def setup_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    """Configure and return a logger instance."""
    logger = logging.getLogger(name)
    logger.setLevel(level)

    handler = logging.StreamHandler()
    handler.setLevel(level)

    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
    )
    handler.setFormatter(formatter)

    if not logger.handlers:
        logger.addHandler(handler)

    return logger


logger = setup_logger(__name__)

# ==============================
# Printing Functions
# ==============================


def print_help() -> None:
    """Display help menu with usage instructions."""
    print(f"\n{Fore.CYAN}{'=' * 80}")
    print(f"{Fore.CYAN}{'HELP MENU':^80}")
    print(f"{Fore.CYAN}{'=' * 80}\n")
    print(f"{Fore.YELLOW}USAGE:")
    print(f"  {Fore.WHITE}python main_osint_tool_complete.py\n")
    print(f"{Fore.YELLOW}ACCEPTED DOMAIN FORMATS:")
    print(f"  {Fore.GREEN}✓ {Fore.WHITE}example.com")
    print(f"  {Fore.GREEN}✓ {Fore.WHITE}www.example.com")
    print(f"  {Fore.GREEN}✓ {Fore.WHITE}https://example.com\n")
    print(f"{Fore.YELLOW}FEATURES:")
    print(f"  {Fore.CYAN}1. {Fore.WHITE}WHOIS, DNS, Geolocation")
    print(f"  {Fore.CYAN}2. {Fore.WHITE}Censys Infrastructure Intelligence")
    print(f"  {Fore.CYAN}3. {Fore.WHITE}Comprehensive Report Export (JSON/CSV)\n")
    print(f"{Fore.YELLOW}SPECIAL COMMANDS:")
    print(f"  {Fore.WHITE}help  {Fore.LIGHTBLACK_EX}- Show this menu")
    print(f"  {Fore.WHITE}exit  {Fore.LIGHTBLACK_EX}- Exit program")
    print(f"  {Fore.WHITE}clear {Fore.LIGHTBLACK_EX}- Clear screen\n")


def print_section(title: str) -> None:
    """Print a formatted section header."""
    print(f"\n{Fore.CYAN}{'=' * 80}\n{title:^80}\n{'=' * 80}\n")


def print_header(title: str, char: str = "=") -> None:
    """Print formatted header."""
    width = 100
    print(f"\n{Fore.CYAN}{char * width}")
    print(f"{Fore.CYAN}{title:^{width}}")
    print(f"{Fore.CYAN}{char * width}\n")


def print_subheader(title: str) -> None:
    """Print formatted subheader."""
    print(f"\n{Fore.LIGHTBLUE_EX}>>> {title} <<<")
    print(f"{Fore.LIGHTBLACK_EX}{'-' * 96}\n")


def print_kv(key: str, value: Any, indent: int = 0) -> None:
    """Print key-value pair with indentation."""
    spacing = "  " * indent
    if value is None or value == "":
        value_str = f"{Fore.RED}[Not Available]"
    elif isinstance(value, list):
        if len(value) == 0:
            value_str = f"{Fore.RED}[Empty]"
        else:
            value_str = f"{Fore.WHITE}{', '.join(str(v) for v in value)}"
    else:
        value_str = f"{Fore.WHITE}{str(value)}"

    print(f"{spacing}{Fore.YELLOW}{key}: {value_str}")


def print_list_items(label: str, items: List[str], indent: int = 0) -> None:
    """Print a list of items with label."""
    spacing = "  " * indent
    if not items:
        print(f"{spacing}{Fore.YELLOW}{label}:")
        print(f"{spacing}  {Fore.RED}[None]")
        return

    print(f"{spacing}{Fore.YELLOW}{label}:")
    for item in items:
        print(f"{spacing}  {Fore.GREEN}• {Fore.WHITE}{item}")

# ===============================================
# helper FUnction to help with the output path
# ===============================================


def ask_user_for_output_path(default_folder="osint_reports") -> str:
    """Ask the user where to save the OSINT reports."""
    print("\nWhere do you want to save the OSINT reports?")
    print(f"Press ENTER to use default directory: ./{default_folder}\n")

    user_input = input("Enter full folder path: ").strip()

    # If user leaves empty → use script directory
    if not user_input:
        base_dir = os.path.dirname(os.path.abspath(__file__))
        output_path = os.path.join(base_dir, default_folder)
    else:
        output_path = os.path.abspath(user_input)

    # Create directory if not exists
    try:
        os.makedirs(output_path, exist_ok=True)
    except Exception as e:
        print(f"{Fore.RED}[!] Could not create directory: {e}")
        print(f"{Fore.YELLOW}Using default directory instead.\n")
        base_dir = os.path.dirname(os.path.abspath(__file__))
        output_path = os.path.join(base_dir, default_folder)
        os.makedirs(output_path, exist_ok=True)

    return output_path


# ==============================
# Data Export / Parser
# ==============================
class OSINTDataParser:
    """Parse and export OSINT data to JSON and CSV formats."""

    def __init__(self, output_dir: str = "./osint_reports"):
        """Initialize parser with output directory and timestamp."""
        # Ensure Path object
        self.output_dir = Path(output_dir)
        if not self.output_dir.exists():
            self.output_dir.mkdir(parents=True, exist_ok=True)

        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        # Store all collected scan data here
        self.data: Dict[str, Any] = {}

    # -----------------------------
    # Add arbitrary scan data
    # -----------------------------
    def add_data(self, section: str, content: dict):
        """Add scan result to a section (e.g., 'whois', 'ipinfo', 'censys')."""
        self.data[section] = content

    # -----------------------------
    # Export collected data
    # -----------------------------
    def export_json(self, filename: str):
        """Export all collected OSINT data to a single JSON file."""
        filepath = self.output_dir / f"{filename}_{self.timestamp}.json"
        try:
            with open(filepath, "w", encoding="utf-8") as f:
                json.dump(self.data, f, indent=4,
                          ensure_ascii=False, default=str)
            print(f"{Fore.GREEN}[✓] JSON report saved: {Fore.WHITE}{filepath}")
            return str(filepath)
        except Exception as e:
            print(f"{Fore.RED}[!] Error exporting JSON: {e}")
            return None

    def export_csv(self, filename: str):
        """Export top-level collected OSINT data to CSV (flattened)."""
        filepath = self.output_dir / f"{filename}_{self.timestamp}.csv"
        try:
            with open(filepath, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Section", "Content"])
                for section, content in self.data.items():
                    writer.writerow([section, str(content)])
            print(f"{Fore.GREEN}[✓] CSV report saved: {Fore.WHITE}{filepath}")
            return str(filepath)
        except Exception as e:
            print(f"{Fore.RED}[!] Error exporting CSV: {e}")
            return None

    # -----------------------------
    # Censys-specific functions
    # -----------------------------
    def save_censys_json(self, domain: str, censys_data: Dict[str, Any]) -> Optional[str]:
        """Save complete Censys data to JSON file."""
        if not censys_data:
            return None
        filename = self.output_dir / f"{domain}_censys_{self.timestamp}.json"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(censys_data, f, indent=2,
                          ensure_ascii=False, default=str)
            print(f"{Fore.GREEN}[✓] Censys JSON saved: {Fore.WHITE}{filename}")
            return str(filename)
        except Exception as e:
            print(f"{Fore.RED}[!] Error saving Censys JSON: {e}")
            return None

    def parse_censys_to_csv(self, domain: str, censys_data: Dict[str, Any]) -> Optional[str]:
        """Parse Censys data and save to organized CSV files."""
        if not censys_data or not isinstance(censys_data, dict):
            return None

        try:
            result = censys_data.get("result", censys_data)
            resource = result.get("resource", result)
            services = resource.get("services", [])

            # -----------------------------
            # Summary CSV
            # -----------------------------
            summary_file = self.output_dir / \
                f"{domain}_censys_summary_{self.timestamp}.csv"
            summary_data = {
                "IP Address": resource.get("ip"),
                "Country": resource.get("location", {}).get("country"),
                "City": resource.get("location", {}).get("city"),
                "ASN": resource.get("autonomous_system", {}).get("asn"),
                "AS Name": resource.get("autonomous_system", {}).get("name"),
                "Organization": resource.get("whois", {}).get("organization", {}).get("name"),
                "Latitude": resource.get("location", {}).get("coordinates", {}).get("latitude"),
                "Longitude": resource.get("location", {}).get("coordinates", {}).get("longitude"),
            }
            with open(summary_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.DictWriter(f, fieldnames=summary_data.keys())
                writer.writeheader()
                writer.writerow(summary_data)
            print(
                f"{Fore.GREEN}[✓] Censys Summary CSV: {Fore.WHITE}{summary_file.name}")

            # -----------------------------
            # Services CSV
            # -----------------------------
            services_file = self.output_dir / \
                f"{domain}_censys_services_{self.timestamp}.csv"
            if services:
                with open(services_file, "w", newline="", encoding="utf-8") as f:
                    fieldnames = ["Port", "Protocol",
                                  "HTTP Status", "Server", "Scan Time"]
                    writer = csv.DictWriter(f, fieldnames=fieldnames)
                    writer.writeheader()
                    for service in services:
                        endpoints = service.get("endpoints", [])
                        for endpoint in endpoints:
                            http = endpoint.get("http", {})
                            server_header = http.get(
                                "headers", {}).get("Server", "N/A")
                            if isinstance(server_header, dict):
                                server = server_header.get(
                                    "headers", ["N/A"])[0]
                            else:
                                server = server_header if server_header else "N/A"

                            row = {
                                "Port": service.get("port"),
                                "Protocol": service.get("protocol"),
                                "HTTP Status": http.get("status_code"),
                                "Server": server,
                                "Scan Time": service.get("scan_time"),
                            }
                            writer.writerow(row)
                print(
                    f"{Fore.GREEN}[✓] Censys Services CSV: {Fore.WHITE}{services_file.name}")

            # -----------------------------
            # Certificates CSV
            # -----------------------------
            certs_file = self.output_dir / \
                f"{domain}_censys_certificates_{self.timestamp}.csv"
            has_certs = False
            with open(certs_file, "w", newline="", encoding="utf-8") as f:
                fieldnames = ["Port", "Subject CN", "Issuer",
                              "Valid From", "Valid Until", "SHA256 FP"]
                writer = csv.DictWriter(f, fieldnames=fieldnames)
                writer.writeheader()
                for service in services:
                    cert = service.get("cert", {})
                    if cert:
                        has_certs = True
                        parsed = cert.get("parsed", {})
                        row = {
                            "Port": service.get("port"),
                            "Subject CN": parsed.get("subject", {}).get("common_name", ["N/A"])[0]
                            if parsed.get("subject", {}).get("common_name") else "N/A",
                            "Issuer": parsed.get("issuer", {}).get("common_name", ["N/A"])[0]
                            if parsed.get("issuer", {}).get("common_name") else "N/A",
                            "Valid From": parsed.get("validity_period", {}).get("not_before"),
                            "Valid Until": parsed.get("validity_period", {}).get("not_after"),
                            "SHA256 FP": cert.get("fingerprint_sha256", "")[:40],
                        }
                        writer.writerow(row)
            if has_certs:
                print(
                    f"{Fore.GREEN}[✓] Censys Certificates CSV: {Fore.WHITE}{certs_file.name}")

            # -----------------------------
            # SANs CSV
            # -----------------------------
            sans_file = self.output_dir / \
                f"{domain}_censys_sans_{self.timestamp}.csv"
            with open(sans_file, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Domain", "Port"])
                for service in services:
                    cert = service.get("cert", {})
                    if cert:
                        for name in cert.get("names", []):
                            writer.writerow([name, service.get("port")])
            print(
                f"{Fore.GREEN}[✓] Censys SANs CSV: {Fore.WHITE}{sans_file.name}")

            return str(summary_file)

        except Exception as e:
            print(f"{Fore.RED}[!] Error parsing Censys CSV: {e}")
            return None

# ----------------------------------------------------------------------------------------
# Export Function
# ----------------------------------------------------------------------------------------


def export_osint_data(domain: str, ip: str,  whois_data: dict,  dns_data: list,  censys_data: dict,  parser: OSINTDataParser) -> None:
    """
    Export OSINT scan results to JSON and CSV files using the provided parser.
    """
    print(f"\n{Fore.CYAN}{'=' * 100}")
    print(f"{Fore.CYAN}{'EXPORTING DATA TO JSON & CSV':^100}")
    print(f"{Fore.CYAN}{'=' * 100}\n")

    # ------------------------------
    # Metadata
    # ------------------------------
    metadata = {
        "domain": domain,
        "ip": ip,
        "export_timestamp": parser.timestamp
    }
    parser.add_data("metadata", metadata)
    print(f"{Fore.GREEN}[✓] Metadata stored in parser.data")

    # ------------------------------
    # WHOIS Data
    # ------------------------------
    if whois_data:
        parser.add_data("whois", whois_data)
        print(f"{Fore.GREEN}[✓] WHOIS data stored in parser.data")
    else:
        print(f"{Fore.YELLOW}[i] No WHOIS data to export")

    # ------------------------------
    # DNS Data
    # ------------------------------
    if dns_data:
        parser.add_data("dns", dns_data)
        print(f"{Fore.GREEN}[✓] DNS records stored in parser.data")
    else:
        print(f"{Fore.YELLOW}[i] No DNS data to export")

    # ------------------------------
    # Censys Data
    # ------------------------------
    if censys_data:
        print(f"{Fore.CYAN}[→] Exporting Censys data...\n")
        parser.save_censys_json(domain, censys_data)
        parser.parse_censys_to_csv(domain, censys_data)
        parser.add_data("censys", censys_data)
    else:
        print(f"{Fore.YELLOW}[i] No Censys data to export")

    # ------------------------------
    # Final unified JSON export
    # ------------------------------
    parser.export_json(domain)
    parser.export_csv(domain)

    print(f"\n{Fore.GREEN}[✓] All data exported successfully!")
    print(f"{Fore.CYAN}[i] Files saved in: {Fore.WHITE}{parser.output_dir}/\n")

# ==============================
# Comprehensive Output Display
# ==============================


def extract_and_display_comprehensive_data(domain: str, ip: str, whois_data: Dict,
                                           dns_data: List, rdns_data: str,
                                           ipinfo_data: Dict, censys_data: Dict) -> None:
    """Display comprehensive OSINT intelligence for target domain."""

    print_header(f"COMPREHENSIVE OSINT INTELLIGENCE REPORT: {domain}", "═")
    print(f"{Fore.CYAN}Report Generated For: {Fore.WHITE}{domain}")
    print(f"{Fore.CYAN}Primary IP Address: {Fore.WHITE}{ip}\n")

    # Section 1: Domain Info
    print_header("1. DOMAIN INFORMATION", "─")
    print_kv("Domain", domain)
    print_kv("Primary IP Address", ip)

    if whois_data:
        print_subheader("WHOIS Records")
        print_kv("Registrant", whois_data.get('registrant'))
        print_kv("Creation Date", whois_data.get('creation_date'))
        print_kv("Expiration Date", whois_data.get('expiration_date'))
        ns = whois_data.get('name_servers')
        if ns:
            print_list_items(
                "Name Servers", ns if isinstance(ns, list) else [ns])
    else:
        print(f"{Fore.YELLOW}WHOIS: {Fore.RED}[No data available]")

    # Section 2: DNS
    print_header("2. DNS & IP RESOLUTION", "─")

    if dns_data and len(dns_data) > 0:
        print_list_items("DNS A Records", dns_data)
    else:
        print(f"{Fore.YELLOW}DNS Records: {Fore.RED}[No data]")

    print_kv("Reverse DNS (PTR)",
             rdns_data if rdns_data else "[Not Available]")

    # Section 3: Geolocation
    print_header("3. GEOLOCATION & NETWORK INFORMATION", "─")

    if ipinfo_data:
        print_subheader("IP Geolocation")
        print_kv("IP Address", ipinfo_data.get('ip'))
        print_kv("Hostname", ipinfo_data.get('hostname'))
        print_kv("City", ipinfo_data.get('city'))
        print_kv("Country", ipinfo_data.get('country'))
        print_kv("Organization/ISP", ipinfo_data.get('org'))
        print_kv("Coordinates", f"{ipinfo_data.get('loc')}")
    else:
        print(f"{Fore.YELLOW}Geolocation: {Fore.RED}[No data]")

    # Section 4: Censys
    if censys_data and isinstance(censys_data, dict):
        print_header("4. CENSYS INFRASTRUCTURE INTELLIGENCE", "─")

        result = censys_data.get('result', censys_data)
        resource = result.get('resource', result)

        print_subheader("Infrastructure Details")
        print_kv("IP Address", resource.get('ip'))

        location = resource.get('location', {})
        if isinstance(location, dict):
            print_subheader("Location Information")
            print_kv("Country", location.get('country'))
            print_kv("City", location.get('city'))
            print_kv("Latitude", location.get(
                'coordinates', {}).get('latitude'))
            print_kv("Longitude", location.get(
                'coordinates', {}).get('longitude'))

        asn = resource.get('autonomous_system', {})
        if isinstance(asn, dict) and asn:
            print_subheader("Autonomous System (ASN)")
            print_kv("ASN Number", asn.get('asn'))
            print_kv("AS Name", asn.get('name'))
            print_kv("BGP Prefix", asn.get('bgp_prefix'))

        services = resource.get('services', [])
        if services:
            print_subheader("Open Services & Ports")
            for idx, service in enumerate(services, 1):
                print(f"{Fore.CYAN}  Service #{idx}")
                print_kv("Port", service.get('port'), 1)
                print_kv("Protocol", service.get('protocol'), 1)

                endpoints = service.get('endpoints', [])
                if endpoints:
                    for ep in endpoints:
                        http = ep.get('http', {})
                        if http:
                            print_kv("HTTP Status", http.get('status_code'), 1)

                cert = service.get('cert', {})
                if cert:
                    parsed = cert.get('parsed', {})
                    if parsed:
                        subj_cn = parsed.get('subject', {}).get(
                            'common_name', ['N/A'])
                        print_kv("Cert Subject",
                                 subj_cn[0] if subj_cn else 'N/A', 1)
                        print_kv("Valid Until", parsed.get(
                            'validity_period', {}).get('not_after'), 1)

                    names = cert.get('names', [])
                    if names and len(names) > 5:
                        print_list_items(
                            f"Certificate SANs ({len(names)} domains)", names[:10], 1)
                        print(
                            f"{Fore.YELLOW}                ... and {len(names) - 10} more domains")
                    elif names:
                        print_list_items("Certificate SANs", names, 1)

    else:
        print_header("4. CENSYS INTELLIGENCE", "─")
        print(
            f"{Fore.YELLOW}Censys: {Fore.RED}[No data available or API key not configured]")

    # Summary
    print_header("SUMMARY & ATTACK SURFACE", "═")

    print_subheader("Key Findings")
    print(f"{Fore.GREEN}✓ Domain: {Fore.WHITE}{domain}")
    print(f"{Fore.GREEN}✓ Primary IP: {Fore.WHITE}{ip}")
    print(f"{Fore.GREEN}✓ Location: {Fore.WHITE}{ipinfo_data.get('city') if ipinfo_data else 'Unknown'}, {ipinfo_data.get('country') if ipinfo_data else 'Unknown'}")
    print(f"{Fore.GREEN}✓ Organization: {Fore.WHITE}{ipinfo_data.get('org') if ipinfo_data else 'Unknown'}")

    if censys_data and isinstance(censys_data, dict):
        resource = censys_data.get('result', {}).get('resource', censys_data)
        services = resource.get('services', [])
        ports = [str(s.get('port'))
                 for s in services if isinstance(s, dict) and s.get('port')]
        print(
            f"{Fore.GREEN}✓ Open Ports: {Fore.WHITE}{', '.join(ports) if ports else 'None detected'}")

    print(
        f"\n{Fore.CYAN}Report Complete. {Fore.GREEN}[✓] All available intelligence gathered.\n")

# ==============================
# Blocking Helper Functions
# ==============================


def is_online(test_host: str = "8.8.8.8", port: int = 53, timeout: float = 3.0):
    """
    Quick check whether we have internet.
    Returns tuple: (True/False, "message")
    """
    try:
        with socket.create_connection((test_host, port), timeout=timeout):
            return True, "OK"
    except Exception as e:
        return False, f"Network unreachable: {e}"


def get_whois_info(domain: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    """Fetch WHOIS information for a domain (blocking)."""
    if not whois_lib:
        msg = "WHOIS module not available. Install: pip install python-whois"
        logging.warning(msg)
        return ("whois_error", msg)

    try:
        info = whois_lib.whois(domain)

        def safe_get(k: str) -> Any:
            return info.get(k) if hasattr(info, 'get') else getattr(info, k, None)

        return ("whois_success", {
            'registrant': safe_get('registrant'),
            'creation_date': safe_get('creation_date'),
            'expiration_date': safe_get('expiration_date'),
            'name_servers': safe_get('name_servers')
        })
    except Exception as e:
        logging.error(f"WHOIS Error: {e}")
        return ("whois_error", str(e))


def get_dns_info(domain: str) -> Tuple[str, Optional[List[str]]]:
    """Resolve DNS A records for a domain (blocking) with better error handling."""
    try:
        answers = resolver.resolve(domain, "A", lifetime=5.0)
        ips = [r.address for r in answers]
        logging.info(f"DNS resolved for {domain}: {ips}")
        return ("dns_success", ips)
    except resolver.NXDOMAIN:
        logging.error(f"DNS NXDOMAIN for {domain}")
        return ("dns_error", None)
    except Exception as e:
        logging.error(f"DNS resolution failed for {domain}: {e}")
        return ("dns_error", None)


def get_reverse_dns(ip: str) -> Tuple[str, Optional[str]]:
    """Perform reverse DNS lookup on an IP address (blocking)."""
    try:
        rev_name = reversename.from_address(ip)
        response = resolver.resolve(rev_name, "PTR")
        result = response[0].to_text() if response else None
        logging.info(f"Reverse DNS for {ip}: {result}")
        return ("rdns_success", result)
    except Exception as e:
        logging.debug(f"Reverse DNS lookup failed for {ip}: {e}")
        return ("rdns_error", None)


def get_ipinfo(ip: str, api_key: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    """Fetch IP geolocation information (blocking) with retries and clearer errors."""
    if not is_online():
        msg = "No network connectivity detected (is_online failed)"
        logging.error(msg)
        return ("ipinfo_error", msg)

    url = f"http://ipinfo.io/{ip}/json"
    if api_key:
        url += f"?token={api_key}"

    tries = 3
    backoff = 1.0
    for attempt in range(1, tries + 1):
        try:
            resp = requests.get(url, timeout=10)
            resp.raise_for_status()
            data = resp.json()
            logging.info(f"IPInfo data fetched for {ip}")
            return ("ipinfo_success", data)
        except requests.exceptions.RequestException as e:
            logging.warning(f"IPInfo attempt {attempt}/{tries} failed: {e}")
            if attempt == tries:
                return ("ipinfo_error", str(e))
            time.sleep(backoff)  # ✅ replaced asyncio.sleep with time.sleep
            backoff *= 2
        except Exception as e:
            logging.exception(f"IPInfo unexpected error: {e}")
            return ("ipinfo_error", str(e))


def is_valid_ip(ip: str) -> bool:
    """Check if string is a valid IP address."""
    try:
        socket.inet_aton(ip)
        return True
    except socket.error:
        return False


def censys_scan_blocking(ip_address: str, api_token: str = os.getenv("CENSYS_API_TOKEN", "")) -> Tuple[str, Optional[Any]]:
    """Censys V3 Platform API blocking host lookup with IP validation and retries."""
    if not api_token:
        logging.warning("Censys API token not provided")
        return ("censys_no_key", None)

    if not is_valid_ip(ip_address):
        logging.error(f"Censys: Invalid IP address provided: {ip_address}")
        return ("censys_invalid_ip", f"Invalid IP address: {ip_address}")

    url = f"https://api.platform.censys.io/v3/global/asset/host/{ip_address}"
    headers = {
        "Accept": "application/vnd.censys.api.v3.host.v1+json",
        "Authorization": f"Bearer {api_token}",
    }
    org_id = os.getenv("CENSYS_ORG_ID", "")
    if org_id:
        headers["X-Organization-ID"] = org_id

    if not is_online():
        logging.error("Network unreachable from censys_scan_blocking")
        return ("censys_error", "Network unreachable")

    tries = 3
    backoff = 1.0
    for attempt in range(1, tries + 1):
        try:
            resp = requests.get(url, headers=headers, timeout=15)
            if resp.status_code == 200:
                logging.info(f"Censys scan successful for IP {ip_address}")
                return ("censys_success", resp.json())
            if resp.status_code == 401:
                logging.error("Censys authentication failed (invalid token)")
                return ("censys_auth_error", None)
            if resp.status_code == 404:
                logging.info(f"Censys: no host found for {ip_address}")
                return ("censys_empty", None)
            if resp.status_code == 422:
                logging.error(
                    f"Censys: Invalid input format (422). Got: {ip_address}")
                return ("censys_invalid_ip", "Invalid host format - must be IP address")
            logging.error(f"Censys error HTTP {resp.status_code}")
            return ("censys_error", resp.status_code)
        except requests.exceptions.RequestException as e:
            logging.warning(
                f"Censys HTTP attempt {attempt}/{tries} failed: {e}")
            if attempt == tries:
                return ("censys_error", str(e))
            time.sleep(backoff)
            backoff *= 2
        except socket.gaierror as e:
            logging.error(f"Censys DNS resolution error (getaddrinfo): {e}")
            return ("censys_error", "DNS resolution failed (getaddrinfo)")
        except Exception as e:
            logging.exception(f"Censys error: {e}")
            return ("censys_error", str(e))


# ==============================
# Async Wrappers
# ==============================

async def async_resolve_ip(domain: str) -> str:
    """Resolve domain to IP address asynchronously with resilient fallbacks."""
    # Normalize domain
    domain = domain.strip()
    try:
        # Primary: system resolver via socket.gethostbyname (fast)
        ip = await asyncio.to_thread(socket.gethostbyname, domain)
        logging.info(f"Resolved {domain} to {ip} (socket.gethostbyname)")
        return ip
    except Exception as e:
        logging.warning(f"socket.gethostbyname failed for {domain}: {e}")

    # Fallback: use dnspython resolver (explicit DNS query)
    try:
        answers = await asyncio.to_thread(resolver.resolve, domain, "A", lifetime=5.0)
        for r in answers:
            ip = r.address
            logging.info(f"Resolved {domain} to {ip} (dns.resolver fallback)")
            return ip
    except Exception as e:
        logging.warning(f"dnspython A-record lookup failed for {domain}: {e}")

    # Final fallback: try getaddrinfo with executor (may behave same as gethostbyname)
    try:
        infos = await asyncio.to_thread(socket.getaddrinfo, domain, None, family=socket.AF_INET)
        if infos:
            ip = infos[0][4][0]
            logging.info(f"Resolved {domain} to {ip} (getaddrinfo fallback)")
            return ip
    except Exception as e:
        logging.error(f"All resolution attempts failed for {domain}: {e}")
        raise socket.gaierror(f"Could not resolve host: {domain}")


async def async_get_whois(domain: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    online, error = is_online()
    if not online:
        return ("whois_no_connection", f"Network issue: {error}")
    """Fetch WHOIS info asynchronously."""
    return await asyncio.to_thread(get_whois_info, domain)


async def async_get_dns(domain: str) -> Tuple[str, Optional[List[str]]]:
    """Fetch DNS info asynchronously."""
    return await asyncio.to_thread(get_dns_info, domain)


async def async_get_reverse_dns(ip: str) -> Tuple[str, Optional[str]]:
    """Fetch reverse DNS info asynchronously."""
    return await asyncio.to_thread(get_reverse_dns, ip)


async def async_get_ipinfo(ip: str, api_key: str) -> Tuple[str, Optional[Dict[str, Any]]]:
    """Fetch IP info asynchronously."""
    online, error = is_online()
    if not online:
        return ("ipinfo_no_connection", f"Network issue: {error}")
    if aiohttp:
        try:
            url = f"http://ipinfo.io/{ip}/json"
            if api_key:
                url += f"?token={api_key}"

            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=10) as resp:
                    data = await resp.json()
                    return ("ipinfo_success", data)
        except asyncio.TimeoutError:
            logging.warning(f"IPInfo timeout for {ip}")
            return ("ipinfo_timeout", None)
        except Exception as e:
            logging.error(f"IPInfo error: {e}")
            return ("ipinfo_error", str(e))
    else:
        return await asyncio.to_thread(get_ipinfo, ip, api_key)


async def async_censys_scan(ip_address: str, api_token: str = os.getenv("CENSYS_API_TOKEN", "")) -> Tuple[str, Optional[Any]]:
    online, error = is_online()
    if not online:
        return ("censys_no_connection", f"Network issue: {error}")

    """Censys V3 Platform API async host lookup (IP only) with improved DNS handling."""
    if not is_valid_ip(ip_address):
        logging.error(f"Censys: Invalid IP format: {ip_address}")
        return ("censys_invalid_ip", f"Invalid IP address: {ip_address}")

    if aiohttp:
        try:
            url = f"https://api.platform.censys.io/v3/global/asset/host/{ip_address}"
            headers = {
                "Accept": "application/vnd.censys.api.v3.host.v1+json",
                "Authorization": f"Bearer {api_token}",
            }
            org_id = os.getenv("CENSYS_ORG_ID", "")
            if org_id:
                headers["X-Organization-ID"] = org_id

            connector_kwargs = {}
            if AsyncResolver is not None:
                connector_kwargs["resolver"] = AsyncResolver()

            connector = aiohttp.TCPConnector(**connector_kwargs)
            async with aiohttp.ClientSession(connector=connector, trust_env=True) as session:
                tries = 3
                backoff = 1.0
                for attempt in range(1, tries + 1):
                    try:
                        async with session.get(url, headers=headers, timeout=15) as resp:
                            if resp.status == 200:
                                return ("censys_success", await resp.json())
                            elif resp.status == 401:
                                return ("censys_auth_error", None)
                            elif resp.status == 404:
                                return ("censys_empty", None)
                            elif resp.status == 422:
                                return ("censys_invalid_ip", "Invalid IP format")
                            else:
                                return ("censys_error", resp.status)
                    except aiohttp.ClientConnectorError as e:
                        logging.warning(
                            f"Censys connector error attempt {attempt}/{tries}: {e}")
                        if attempt == tries:
                            return ("censys_error", f"connector_error: {e}")
                        await asyncio.sleep(backoff)  # ✅ correct async sleep
                        backoff *= 2
                    except asyncio.TimeoutError:
                        logging.warning("Censys request timeout")
                        if attempt == tries:
                            return ("censys_timeout", None)
                        await asyncio.sleep(backoff)  # ✅ correct async sleep
                        backoff *= 2
        except Exception as e:
            logging.exception(f"Censys async error: {e}")
            if isinstance(e, socket.gaierror):
                return ("censys_error", "DNS resolution failed (getaddrinfo)")
            return ("censys_error", str(e))

    # fallback to blocking scan
    return await asyncio.to_thread(censys_scan_blocking, ip_address, api_token)

# ==============================
# Main Async Functions
# ==============================


async def process_basic_info(domain: str, ipinfo_api_key: str) -> Tuple[Optional[str], Optional[str], Optional[Dict], Tuple, Tuple, Tuple]:
    """Process and display basic domain information."""
    print_section("DOMAIN INFORMATION")
    original_domain = domain
    domain = domain.strip().replace('http://', '').replace('https://', '')
    if domain.startswith('www.'):
        domain = domain[4:]
    domain = domain.split('/')[0].split('?')[0].split(':')[0].strip()

    if not domain:
        print(
            f"{Fore.RED}[!] Invalid domain after cleaning: {original_domain}")
        logging.error(f"Invalid domain: {original_domain}")
        return None, None, None, None, None, None

    print(f"{Fore.CYAN}[i] Cleaned domain: {domain}\n")

    try:
        ip = await async_resolve_ip(domain)
        print_kv("IP Address", ip)
    except Exception as e:
        print(f"{Fore.RED}[!] Unable to resolve domain: {domain}")
        print(f"{Fore.YELLOW}[i] Error: {e}")
        logging.error(f"Failed to resolve domain {domain}: {e}")
        return None, domain, None, None, None, None

    # Concurrent tasks
    whois_task = asyncio.create_task(async_get_whois(domain))
    dns_task = asyncio.create_task(async_get_dns(domain))
    rdns_task = asyncio.create_task(async_get_reverse_dns(ip))
    ipinfo_task = asyncio.create_task(async_get_ipinfo(ip, ipinfo_api_key))

    whois_res, dns_res, rdns_res, ipinfo_res = await asyncio.gather(
        whois_task, dns_task, rdns_task, ipinfo_task, return_exceptions=False
    )

    # Process WHOIS
    status, whois_data = whois_res
    if status == "whois_success":
        print_kv("Registrant", whois_data['registrant'])
        print_kv("Creation Date", whois_data['creation_date'])
        print_kv("Expiration Date", whois_data['expiration_date'])

    return ip, domain, whois_data, dns_res, rdns_res, ipinfo_res


async def main_async(domain: str, ipinfo_key: str, censys_token: str, parser: OSINTDataParser) -> None:
    """Main async function - orchestrates all scans and displays comprehensive report."""
    # 1) Check Internet connectivity BEFORE running anything
    online, error = is_online()
    if not online:
        print(Fore.RED + f"[!] Internet connectivity issue detected: {error}")
        print(Fore.YELLOW +
              "[!] OSINT scan aborted. Please check your network or DNS.")
        return

    if not domain or not domain.strip():
        print(f"{Fore.RED}[!] Error: Domain name cannot be empty!")
        logging.error("Empty domain provided")
        return

    domain = domain.strip()
    logging.info(f"Starting scan for domain: {domain}")

    # Get basic info
    result = await process_basic_info(domain, ipinfo_key)
    if result is None or result[1] is None:
        print(f"\n{Fore.RED}[!] Cannot proceed without a valid domain.")
        logging.error(f"Invalid domain after processing: {domain}")
        return

    ip, clean_domain, whois_data, dns_res, rdns_res, ipinfo_res = result

    # Extract data from tuples
    dns_status, dns_ips = dns_res
    rdns_status, rdns_data = rdns_res
    ipinfo_status, ipinfo_data = ipinfo_res

    # Get Censys data
    censys_status, censys_data = await async_censys_scan(ip, censys_token) if ip else ("censys_no_key", None)
    logging.info(f"Censys scan status for {ip}: {censys_status}")

    # Display comprehensive report
    extract_and_display_comprehensive_data(
        domain=clean_domain,
        ip=ip,
        whois_data=whois_data if isinstance(whois_data, dict) else None,
        dns_data=dns_ips if dns_status == "dns_success" else [],
        rdns_data=rdns_data if rdns_status == "rdns_success" else None,
        ipinfo_data=ipinfo_data if ipinfo_status == "ipinfo_success" else None,
        censys_data=censys_data if censys_status == "censys_success" else None
    )

    # Export data to JSON and CSV
    export_osint_data(
        domain=clean_domain,
        ip=ip,
        whois_data=whois_data if isinstance(whois_data, dict) else {},
        dns_data=dns_ips if dns_status == "dns_success" else [],
        censys_data=censys_data if censys_status == "censys_success" else None,
        parser=parser
    )

    logging.info(f"Scan completed for domain: {domain}")


# ==============================
# CLI Loop
# ==============================

def main() -> None:
    """Main CLI entry point."""
    logger_main = setup_logger(__name__)

    print(Fore.LIGHTWHITE_EX + "-" * 80)
    print(Fore.RED + '''
#  ██████╗  ██████╗ ███╗   ███╗███████╗███████╗████████╗ ██████╗██╗  ██╗███████╗██████╗ 
#  ██╔══██╗██╔═══██╗████╗ ████║██╔════╝██╔════╝╚══██╔══╝██╔════╝██║  ██║██╔════╝██╔══██╗
#  ██║  ██║██║   ██║██╔████╔██║█████╗  █████╗     ██║   ██║     ███████║█████╗  ██████╔╝
#  ██║  ██║██║   ██║██║╚██╔╝██║██╔══╝  ██╔══╝     ██║   ██║     ██╔══██║██╔══╝  ██╔══██╗
#  ██████╔╝╚██████╔╝██║ ╚═╝ ██║██║     ███████╗   ██║   ╚██████╗██║  ██║███████╗██║  ██║
#  ╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═╝     ╚══════╝   ╚═╝    ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
    ''')
    print(Fore.LIGHTGREEN_EX + "\t\t\tWelcome to Domain Fetcher")
    print(Fore.LIGHTWHITE_EX + '\t\t\tAuthor: Aditya Pachghare\n')
    print(Fore.CYAN + "\t\t Domain Intelligence & Security Scanner\n")
    print(Fore.LIGHTWHITE_EX + "-" * 80)
    print(f"{Fore.YELLOW}\n  Type 'help' for usage instructions, 'exit' to quit\n")
    print(Fore.LIGHTWHITE_EX + "-" * 80 + "\n")

    config = Config.get_api_keys()
    logger_main.info("Application started")

    # Ask for domain only once
    target_domain = input("Enter target domain: ").strip()

    # Normalize the domain
    domain = re.sub(r'^https?://(www\.)?', '', target_domain).split('/')[0]

    if not target_domain:
        print(f"{Fore.RED}[!] No domain provided! Exiting...")
        return

    # Ask for output directory
    output_path = ask_user_for_output_path()
    parser = OSINTDataParser(output_dir=Path(output_path))
    print(f"\nSaving reports to: {output_path}")

    while True:
        try:
            # Start OSINT scan for the domain already provided
            print(f"\n{Fore.GREEN}[+] Starting scan for: {target_domain}")
            print(
                f"{Fore.CYAN}[i] Resolving domain and gathering intelligence...\n")

            try:
                asyncio.run(main_async(
                    target_domain,
                    config["ipinfo"],
                    config["censys_token"],
                    parser
                ))
            except Exception as e:
                print(f"{Fore.RED}[!] Error running scan: {e}")
                logger_main.error(f"Scan error: {e}")

            print(f"\n{Fore.CYAN}{'=' * 100}\n")

            # Ask if user wants to scan again (same domain or new domain)
            continue_scan = input(
                f"{Fore.YELLOW}Scan another domain? (y/n): {Fore.WHITE}").strip().lower()

            if continue_scan in ['y', 'yes']:
                # Ask for new domain if user wants to continue
                target_domain = input("Enter target domain: ").strip()
                if not target_domain:
                    print(f"{Fore.RED}[!] No domain provided! Exiting loop...")
                    break
                continue
            else:
                print(f"\n{Fore.GREEN}[✓] Thank you for using Domain Fetcher!")
                print(f"{Fore.CYAN}[i] Stay secure! Goodbye!\n")
                logger_main.info("User exited application")
                break

        except KeyboardInterrupt:
            print(f"\n\n{Fore.YELLOW}[!] Scan interrupted by user.")
            print(f"{Fore.GREEN}[✓] Thank you for using Domain Fetcher!")
            print(f"{Fore.CYAN}[i] Stay secure! Goodbye!\n")
            logger_main.info("Application interrupted by user")
            break

        except Exception as e:
            print(f"\n{Fore.RED}[!] Unexpected error: {e}")
            print(
                f"{Fore.YELLOW}[i] Please try again or type 'help' for assistance.\n")
            logger_main.error(f"Unexpected error: {e}")


if __name__ == "__main__":
    main()
