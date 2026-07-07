"""
src/red_audit/scanners/ad.py - Stealthy Active Directory Enumeration
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

from collections.abc import Generator
from typing import Any

from ldap3 import ALL, NTLM, SUBTREE, Connection, Server
from ldap3.core.exceptions import LDAPException

from red_audit.utils.logger import log


class ADScanner:
    """
    Worker Class: AD Scanner (Spoke)
    Receives ALL configuration via function arguments or registry lookups.
    Zero hardcoded values - complete architectural compliance.
    """

    def __init__(
        self,
        target_dc: str,
        domain: str,
        username: str,
        password: str,
        ntlm_hash: str,
        page_size: int,
        use_ssl: bool = False,
        config: dict[str, Any] | None = None
    ) -> None:
        """
        Initialize with configuration from registry.
        """

        self.target_dc = target_dc
        self.domain = domain
        self.username = username
        self.password = password
        self.ntlm_hash = ntlm_hash
        self.page_size = page_size
        self.use_ssl = use_ssl
        self.config = config or {}

    def _query_ldap(
        self,
        conn: Connection,
        search_base: str,
        search_filter: str,
        attributes: list[str],
        page_size: int
    ) -> Generator[dict[str, Any], None, None]:
        """
        Executes a paged LDAP query against the Domain Controller.
        AD environments can have 100,000+ objects. Using a paged search
        (fetching chunks of 1,000 at a time) is mandatory to prevent the Pi 5
        from suffering an Out-of-Memory (OOM) crash while parsing the responses.
        """

        try:
            entry_generator = conn.extend.standard.paged_search(
                search_base=search_base,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=attributes,
                paged_size=page_size,
                generator=True
            )
            for entry in entry_generator:
                if 'attributes' in entry and entry['attributes']:
                    yield entry['attributes']
        except LDAPException as e:
            log.debug(f"LDAP query failed for filter {search_filter}: {e}")
        except Exception as e:
            log.error(f"Unexpected error during LDAP enumeration: {e}")

    def execute(self, dynamic_payload: dict[str, Any]) -> list[dict[str, Any]]:
        """
        Main entrypoint for Active Directory enumeration.
        Extracts highly weaponizable AD configurations (like Kerberoasting targets) via standard LDAP queries.
        This blends in with normal administrative traffic, bypassing typical endpoint protections.
        """

        all_findings: list[dict[str, Any]] = []

        target_dc = dynamic_payload.get("target_dc", self.target_dc)
        domain = dynamic_payload.get("domain", self.domain)
        username = dynamic_payload.get("username", self.username)
        password = dynamic_payload.get("password", self.password)
        ntlm_hash = dynamic_payload.get("ntlm_hash", self.ntlm_hash)
        page_size = dynamic_payload.get("page_size", self.page_size)
        use_ssl = dynamic_payload.get("use_ssl", self.use_ssl)

        port = 636 if use_ssl else 389

        log.info(
            f"[*] Analyzing Active Directory on {target_dc}:{port} "
            f"| User: {domain}\\{username}"
        )

        if not domain or not username or (not password and not ntlm_hash):
            log.warning(
                "[!] AD enumeration requires a domain, username, and "
                "either a password or NTLM hash. Skipping."
            )
            return all_findings

        # --- Pass-The-Hash Formatting ---
        formatted_hash = ntlm_hash
        if ntlm_hash and ":" not in ntlm_hash:
            formatted_hash = f"aad3b435b51404eeaad3b435b51404ee:{ntlm_hash}"

        auth_secret = formatted_hash if formatted_hash else password

        try:
            server = Server(target_dc, port=port, use_ssl=use_ssl, get_info=ALL)

            with Connection(
                server,
                user=f"{domain}\\{username}",
                password=auth_secret,
                authentication=NTLM,
                auto_bind=True
            ) as conn:

                search_base = server.info.other.get(
                    'defaultNamingContext', [None]
                )[0]

                if not search_base:
                    log.error("[-] Could not determine LDAP search base.")
                    return all_findings

                log.debug(f"[+] Bound to LDAP. Search Base: {search_base}")

                # --- HUNT 1: Kerberoastable Users (T1558.003) ---
                spn_filter = (
                    "(&(objectClass=user)(objectCategory=person)"
                    "(servicePrincipalName=*)(!(userAccountControl:1.2.840."
                    "113556.1.4.803:=2)))"
                )
                spn_users = self._query_ldap(
                    conn, search_base, spn_filter,
                    ['sAMAccountName', 'servicePrincipalName'], page_size
                )

                for user in spn_users:
                    account_name = user.get('sAMAccountName', 'Unknown')
                    all_findings.append({
                        "title": f"Kerberoastable Account: {account_name}",
                        "description": (
                            f"User {account_name} has a registered SPN, making "
                            "it vulnerable to offline ticket cracking."
                        ),
                        "severity": "High",
                        "module": "ad",
                        "category": "Credential Access",
                        "affected_object": account_name,
                        "evidence": f"SPNs: {user.get('servicePrincipalName')}",
                        "mitre_attack_id": "T1558.003",
                        "mitre_attack_name": "Kerberoasting",
                        "raw_data": {
                            "account": account_name,
                            "spns": user.get('servicePrincipalName')
                        }
                    })

                # --- HUNT 2: AS-REP Roastable Users (T1558.004) ---
                asrep_filter = (
                    "(&(objectClass=user)(objectCategory=person)"
                    "(userAccountControl:1.2.840.113556.1.4.803:=4194304))"
                )
                asrep_users = self._query_ldap(
                    conn, search_base, asrep_filter, ['sAMAccountName'], page_size
                )

                for user in asrep_users:
                    account_name = user.get('sAMAccountName', 'Unknown')
                    all_findings.append({
                        "title": f"AS-REP Roastable Account: {account_name}",
                        "description": (
                            f"User {account_name} does not require Kerberos "
                            "pre-authentication."
                        ),
                        "severity": "High",
                        "module": "ad",
                        "category": "Credential Access",
                        "affected_object": account_name,
                        "mitre_attack_id": "T1558.004",
                        "mitre_attack_name": "AS-REP Roasting",
                        "raw_data": {"account": account_name}
                    })

                # --- HUNT 3: Passwords Not Required ---
                nopass_filter = (
                    "(&(objectClass=user)(objectCategory=person)"
                    "(userAccountControl:1.2.840.113556.1.4.803:=32))"
                )
                nopass_users = self._query_ldap(
                    conn, search_base, nopass_filter, ['sAMAccountName'], page_size
                )

                for user in nopass_users:
                    account_name = user.get('sAMAccountName', 'Unknown')
                    all_findings.append({
                        "title": f"Account with No Password Required: {account_name}",
                        "description": (
                            f"User {account_name} is configured to not require "
                            "a password."
                        ),
                        "severity": "Critical",
                        "module": "ad",
                        "category": "Vulnerability",
                        "affected_object": account_name,
                        "mitre_attack_id": "T1078.002",
                        "mitre_attack_name": "Valid Accounts: Domain Accounts",
                        "raw_data": {"account": account_name}
                    })

                # --- HUNT 4: High-Value Group Mapping (T1069.002) ---
                target_groups = dynamic_payload.get(
                    "target_groups",
                    ["Domain Admins", "Enterprise Admins", "Backup Operators"]
                )

                # Prevent invalid LDAP query if target_groups is empty
                if target_groups:
                    group_parts = "".join([f"(sAMAccountName={g})" for g in target_groups])
                    group_filter = f"(&(objectClass=group)(|{group_parts}))"

                    high_value_groups = self._query_ldap(
                        conn, search_base, group_filter,
                        ['sAMAccountName', 'member'], page_size
                    )

                    for group in high_value_groups:
                        group_name = group.get('sAMAccountName', 'Unknown')
                        members = group.get('member', [])

                        if isinstance(members, str):
                            members = [members]

                        clean_members = [
                            m.split(',')[0].replace('CN=', '') for m in members
                        ] if members else ["No members found"]

                        all_findings.append({
                            "title": f"High-Value Group Enumerated: {group_name}",
                            "description": (
                                f"Identified {len(members)} members in the "
                                f"privileged '{group_name}' group."
                            ),
                            "severity": "Info",
                            "module": "ad",
                            "category": "Discovery",
                            "affected_object": group_name,
                            "evidence": f"Members: {', '.join(clean_members)}",
                            "mitre_attack_id": "T1069.002",
                            "mitre_attack_name": "Permission Groups Discovery",
                            "raw_data": {"group": group_name, "members": members}
                        })

        except LDAPException as e:
            log.error(f"[-] LDAP Authentication or Query failed on {target_dc}: {e}")
        except Exception as e:
            log.error(f"[-] AD Enumeration failed on {target_dc}: {e}")

        log.info(
            f"[+] AD Scan complete. Discovered {len(all_findings)} highly "
            "weaponizable targets."
        )
        return all_findings

# --- Factory Function for Worker Creation ---

def create_ad_scanner(
    target_dc: str,
    domain: str,
    username: str,
    password: str,
    ntlm_hash: str,
    page_size: int,
    use_ssl: bool = False,
    config: dict[str, Any] | None = None
) -> ADScanner:
    """
    Factory function for creating ADScanner worker.
    """

    return ADScanner(
        target_dc=target_dc,
        domain=domain,
        username=username,
        password=password,
        ntlm_hash=ntlm_hash,
        page_size=page_size,
        use_ssl=use_ssl,
        config=config or {}
    )
