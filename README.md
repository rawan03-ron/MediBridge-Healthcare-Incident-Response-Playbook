# 🏥 First 24 Hours Incident Response Plan: MediBridge Clinic (`Case HD-11829`)

**Lead Analyst / Acting IC:** Rawan Semrin  
**Program:** NCSC — Masar Cybersecurity Training (Incident Handling & Crisis Management)  
**Target Sector:** Healthcare (`~450` Staff, `6` Sites — EHR, PACS/DICOM, Pharmacy)  
**Classification:** `TLP:WHITE` — Educational & Operational Simulation  

---

## 1. Incident Context & Technical Telemetry

* **Primary Affected Host:** `CLN-WS-19` (`10.10.30.57` / MAC `54-bf-64-2a-9c-11`, Clinics `VLAN 30`)
* **Compromised Identity:** `lina.a@medibridge.local` (Clinic Nurse)
* **Attack Vector:** Spoofed invoice phishing email (`spf=fail; dmarc=none`) from `billing-portal[.]care` (`Message-ID: <20251016-0419@billing-portal[.]care>`) delivering macro-enabled `Invoice_Oct-2025.docm` (`~212 KB`).
* **Process Execution Chain (`04:23:41 UTC`):** `WINWORD.EXE (PID 2896)` ➔ `powershell.exe (PID 3140) -ExecutionPolicy Bypass`
* **Network & DNS Indicators (`04:21–04:26 UTC`):** Burst of 9 DNS queries (including `NXDOMAIN` patterns) to subdomains of `billing-portal[.]care` and `cdn-[redacted].cloud`, followed by outbound HTTPS sessions to `104.82.23.12:443` and `172.67.139.19:443`.
* **Critical Operational Constraint:** Clinics open at `05:00 UTC`; `VLAN 30` has east-west access to Imaging `PACS` (`10.10.50.20`, TCP `104` DICOM), and switch ACL changes require a `20–30 min` NetOps SLA.

---

## 2. Six-Phase 24-Hour Incident Response Plan

### Phase 1: Identification (`04:23 – 04:34 UTC`)
* **Incident Confirmation:** Verified malicious macro execution on `CLN-WS-19` (`10.10.30.57`) evidenced by `WINWORD.EXE (PID 2896)` spawning `powershell.exe (PID 3140)` with `-ExecutionPolicy Bypass`.
* **Initial Vector & Scope:** Phishing email carrying `Invoice_Oct-2025.docm`. Currently scoped to a single endpoint, with high lateral-movement risk toward `VLAN 50` (PACS Imaging) and EHR services.
* **Immediate Escalation (`04:30 UTC`):** Manually paged the Incident Response Lead and on-duty NetOps engineer to close the overnight automated paging gap.

### Phase 2: Containment (`04:35 – 04:55 UTC`)
* **Account Control (`04:35 UTC`):** Immediately locked `lina.a`, reset credentials, and revoked all active O365/Hybrid IdP sessions.
* **Perimeter Egress Block (`04:36 UTC`):** Blocked C2 IP addresses (`104.82.23.12` and `172.67.139.19`) and `billing-portal[.]care` domains at the perimeter firewall and Clinics DNS (`10.10.30.10`).
* **Surgical Network Isolation (`04:40 – 04:55 UTC`):** Engaged NetOps to apply a switch ACL restricting MAC `54-bf-64-2a-9c-11` from reaching `VLAN 50` (PACS), `VLAN 10` (Core Services), and outbound Internet—while preserving management subnet access for live memory capture.
* **Rollback Plan:** Should clinical workflows suffer acute disruption, deploy a clean spare workstation to the nurse station within 15 minutes rather than lifting the ACL on `CLN-WS-19`.

### Phase 3: Eradication (`05:00 – 08:00 UTC`)
* **Volatile Forensics First:** Captured full physical memory (`RAM`) and extracted full PowerShell command-line arguments prior to powering down or wiping the host.
* **Artifact Preservation:** Retrieved the original `Invoice_Oct-2025.docm` from local browser/Office temporary directories and exported the original `.eml` message from the O365 Admin Center for chain-of-custody storage.
* **Enterprise Email Purge:** Executed an organization-wide O365 Content Search & Purge targeting `Message-ID: <20251016-0419@billing-portal[.]care>` and sender domain `billing-portal[.]care`.
* **Host Decommissioning:** Wiped the compromised OS instance on `CLN-WS-19`.

### Phase 4: Recovery (`08:00 – 17:00 UTC`)
* **Clean Gold-Image Rebuild:** Re-imaged `CLN-WS-19` using the hardened Windows 10 `22H2` Gold Image with all security patches applied up to the current date.
* **Validation & Telemetry Monitoring:** Placed the rebuilt host under heightened DNS and EDR monitoring for 6 hours to verify zero `NXDOMAIN` bursts or unauthorized egress.
* **Staged Reintegration:** Rejoined `CLN-WS-19` to the corporate domain and returned it to active clinical duty prior to the `17:00 UTC` shift.

### Phase 5: Lessons Learned (`Within 48 Hours`)
* **Post-Mortem Review:** Evaluated the `20–30 min` manual NetOps ACL SLA and the absence of automated EDR host isolation.
* **Operational Metrics Recorded:** Time-to-Detect (`TTD`: `~5 mins` from macro execution) and Time-to-Contain (`TTC`: `~32 mins` to full ACL enforcement).
* **Runbook Enrichment:** Updated the Healthcare Phishing & Macro Runbook with extracted PowerShell indicators, C2 domains, and forensic memory-capture procedures.

### Phase 6: Preparation & Architecture Retrofit
* **EDR Policy Enforcement:** Configured the endpoint agent to trigger automated host isolation on high-confidence `Office -> PowerShell (-ExecutionPolicy Bypass)` execution chains.
* **Alert Routing & Paging Tree:** Updated after-hours escalation rules so `Medium` and `High` severity alerts automatically page the Incident Response Lead alongside the on-call sysadmin.
* **Macro & Mail Hardening:** Blocked internet-originating VBA macros via GPO (`Mark of the Web`) and enforced strict `DMARC/SPF` quarantine policies on external mail gateways.

---

## 3. Containment Decision Matrix

| Containment Option | Speed | Business Impact | Reversibility | Evidence Risk | Owner | Go / No-Go Criteria |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **A) Host Isolation (Switch ACL)** | `20–30m` | `★★★★☆` (High — Nurse station offline) | `★★★★☆` (High) | `★★★☆☆` (Moderate — Must retain Mgmt VLAN) | NetOps | **GO** upon confirming `WINWORD -> PowerShell` C2 activity to protect PACS (`VLAN 50`). |
| **B) Account Controls (Lock & Revoke)** | `2m` | `★☆☆☆☆` (Low — Quick re-issue) | `★★★★★` (Immediate) | `★☆☆☆☆` (None) | On-Call Sysadmin | **IMMEDIATE GO** upon medium/high-confidence credential or macro alert. |
| **C) Full VLAN 30 ACL Block** | `25m` | `★★★★★` (Severe — Halts all clinic care) | `★★★★☆` (High) | `★★☆☆☆` (Low) | NetOps | **NO-GO** unless multi-host lateral movement is confirmed across `VLAN 30`. |

* **Selected Strategy (`Hybrid: B ➔ A`):** Execute **Option B (Immediate Account Lock & Session Revocation)** within 2 minutes to neutralize identity abuse, followed immediately by **Option A (Surgical MAC-based Switch ACL)** to isolate `CLN-WS-19` from PACS (`VLAN 50`) while preserving management access for volatile memory forensics.

---

## 4. Incident Communications

### 4.1 Executive Leadership Update (`05:00 UTC`)
> **Subject:** `[CONTAINED]` Security Incident at MediBridge Clinics (`Case HD-11829`)  
> **Business Impact:** Minimal. A single nurse workstation (`CLN-WS-19`) has been isolated prior to clinic opening; telemetry confirms **zero unauthorized access** to patient imaging (`PACS`) or `EHR` systems.  
> **Actions Taken:** Affected user credentials have been reset, external malicious IPs/domains blocked at the perimeter firewall, and network isolation applied to the workstation.  
> **Next Steps:** Forensic memory capture is underway, followed by a clean system rebuild and organization-wide email sweep.  
> **Incident Commander:** Rawan Semrin (Lead Cybersecurity Analyst)

### 4.2 Clinical & Administrative Staff Advisory
> **Subject:** Safety Alert: Suspicious `"Outstanding Invoice"` Emails  
> **Guidance:** Please **do NOT open** any email or attachment named `"Invoice_Oct-2025.docm"`. If you received this email or clicked `"Enable Content"` in Microsoft Word, leave your computer powered on and contact the IT Helpdesk immediately at **ext. 911**. All clinics remain open and operating normally; one workstation at the main nurse station is temporarily offline for maintenance.

---

## 5. Phase Transition & Incident Closure Criteria

| Transition Gate | Mandatory Verification Criteria |
| :--- | :--- |
| **Containment ➔ Eradication** | `lina.a` account locked and sessions revoked; C2 IPs/domains blocked at firewall/DNS; `CLN-WS-19` isolated from `VLAN 50` (PACS) and Internet; volatile `RAM` image and `.docm`/`.eml` artifacts preserved in the IR Vault. |
| **Eradication ➔ Recovery** | Compromised OS on `CLN-WS-19` wiped; O365 `Search & Purge` completed across all mailboxes for `Message-ID: <20251016-0419@billing-portal[.]care>` with zero remaining copies. |
| **Recovery ➔ Incident Closure** | `CLN-WS-19` rebuilt from patched Gold Image (`22H2`), validated clean over 6 hours of DNS/EDR telemetry, and returned to `VLAN 30`; user password rotated with MFA verified; chain-of-custody logs and final post-incident report signed off by the Incident Commander. |
