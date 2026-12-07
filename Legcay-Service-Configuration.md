# Legacy Service Configuration

**Definition:** Many breaches don't come from clever new exploits — they come from old services left running with their original, permissive setup: default accounts never removed, guest access never disabled, file shares never locked down, and endpoints nobody remembered to document or retire.

---

## 1. Common weaknesses and misconfigurations

| Type | What goes wrong |
|---|---|
| Default or guest access | Services (FTP, SMB, databases, admin panels, IoT/management interfaces) left with factory default accounts, or anonymous/guest login enabled |
| Unauthenticated file shares | SMB, NFS, FTP, or SMB/Samba shares that allow anonymous read (or write) access to files |
| Exposed or undocumented endpoints | Old API versions, test/staging endpoints, or management interfaces left reachable from the network and forgotten over time |
| Unnecessary services running | Services installed by default (telnet, old mail daemons, printing services) that nobody uses but nobody disabled |
| Outdated software versions | Legacy services running old, unpatched versions with known public vulnerabilities |
| No network segmentation | Internal-only services (admin interfaces, databases) reachable from the same network as regular users or the internet |
| Verbose service banners | Services that reveal exact version numbers, making it trivial to match them against known vulnerabilities |

---

## 2. How these are exploited

### 2.1 Discovery
- **Port/service scanning** (e.g. `nmap -sV`) identifies open ports and service versions.
- **Share enumeration** (e.g. `smbclient -L`, `showmount -e`) lists available shares/exports and tests for anonymous access.
- **Banner grabbing** reads version strings directly from a service's greeting or headers.

### 2.2 Exploiting default/guest access
- Attempt anonymous or guest login on any discovered service (FTP, SMB, database, admin panel).
- If anonymous access is allowed, browse or download available files directly — no credentials needed.
- Check whether a default admin account was ever changed from its out-of-the-box state.

### 2.3 Unauthenticated file shares
- Once connected anonymously, list and download files: these often contain configuration files, backups, credentials, or source code that lead to further compromise (see Injection and Information Exposure pages).
- Some misconfigured shares also permit anonymous *write*, allowing an attacker to plant a malicious file.

### 2.4 Exposed/undocumented endpoints
- Found via directory brute-forcing (`gobuster`, `ffuf`), reading client-side JavaScript, checking API documentation left public, or searching old backups/version-control history.
- Old API versions sometimes skip security fixes applied to the current version, making them an easier path in.

### 2.5 Known-vulnerability exploitation
- Once a service and exact version are identified, the attacker checks public vulnerability databases (CVE) for known exploits affecting that version and runs or adapts an existing exploit.

**Impact:** direct access to sensitive files, credentials, or an initial foothold on the network that can be pivoted from toward other systems.

---

## 3. How to defend

### Primary defences
- **Disable unused services** entirely rather than leaving them "off by default" but installed and reachable.
- **Remove or disable default/guest accounts**, and require authentication for every service, including internal ones.
- **Lock down file shares** to only the specific users/groups who need access; disable anonymous/guest read and write.
- **Inventory and decommission** old endpoints, API versions, and test/staging environments that are no longer needed — don't just leave them "hidden."
- **Patch and update** legacy services on a defined schedule; if a service can't be updated, isolate or retire it.

### Defence in depth
- **Network segmentation:** keep internal/admin services on a separate network segment, not reachable from general user networks or the internet.
- **Minimize service banners:** suppress or generalize version information where possible (this slows reconnaissance; it is not a substitute for patching).
- **Regular asset inventory and scanning** of your own network to catch forgotten services before an attacker finds them.
- **Least privilege on shares:** read-only by default, write access only where explicitly required.
- **Change management:** any new service deployment should include a checklist step for "default credentials changed, unused features disabled."

---

## 4. Quick summary

| | Weakness | Exploit | Fix |
|---|---|---|---|
| Default/guest access | Factory accounts never changed/disabled | Login with default/guest credentials | Remove defaults, require auth everywhere |
| File shares | Anonymous read/write allowed | Connect and browse/download/plant files | Restrict shares to authorized users only |
| Forgotten endpoints | Old/test APIs left reachable | Discover via brute-forcing or leaked docs | Inventory and decommission unused endpoints |
| Outdated versions | Unpatched legacy service | Exploit known public vulnerability | Patch on a schedule, isolate if unpatchable |

## References
- OWASP Top 10: Security Misconfiguration
- CIS Benchmarks (service hardening guides)
- PortSwigger Web Security Academy: Information disclosure labs