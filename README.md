# PHP Remediator

**Unattended, evidence-driven remediation for standalone PHP running under IIS FastCGI on Windows.**

![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20IIS-0078D4)
![Language](https://img.shields.io/badge/PowerShell-5.1%20lab%20tested-5391FE)
![Release](https://img.shields.io/badge/revision-2.2%20pilot%20fix%201-334155)
![Validation](https://img.shields.io/badge/real%20VM-patch%20%2B%20repeat%20pass-16803C)
![Deployment](https://img.shields.io/badge/deployment-validate%20locally-D97706)

PHP is frequently shipped as a ZIP, installed into an arbitrary directory, or embedded in another product. Installing another copy of PHP does not necessarily change the executable IIS actually runs. This project discovers IIS's configured runtime, validates eligibility, stages a pinned same-branch update beside the existing runtime, switches the affected IIS configuration, and verifies the result through live HTTP requests and process evidence.

**The objective is to update what IIS actually executes, not merely to put a newer version on disk.**

> [!IMPORTANT]
> This is an independently shared **pilot-tested** remediation tool, not a universal PHP installer or a certification of production safety. The default script mode is **Remediate** and changes IIS when it determines a target is eligible. Start with **Audit**, review the source and package pins, and test in your own environment before enabling unattended changes. The tested lab path does not establish compatibility with every application or Windows version.

## Quick links

- [Remediation script](PHP-IIS-FastCGI-Remediation-V2.2-RMM-Reviewed.ps1)
- [Disposable IIS/PHP lab installer](lab/Install-PHP-8.4.27-IIS-Lab.ps1)
- [Pilot acceptance and fault-injection matrix](docs/Pilot-Test-Matrix.md)
- [Usage](#quick-start) · [RMM integration](#rmm-integration) · [Results](#reading-the-result) · [Limitations](#scope-and-limitations)

## What it does

| Feature | Implementation |
| --- | --- |
| Discover active configuration | Reads IIS FastCGI registrations, effective handlers, applications, application pools, and configured web roots. Uses file metadata and PE architecture, not a guessed install path or only a running-process snapshot. |
| Detect ambiguous ownership | Checks for vendor/stack paths, registered products, Windows service consumers, scheduled tasks, non-IIS PHP consumers and unsafe paths. Refuses ambiguous candidates. |
| Select a patch | Exact version, architecture, compiler family and NTS package are pinned in the script. Same minor branch only; no silent major/minor migration. |
| Stage safely | Fetches a named official HTTPS ZIP (or uses an explicitly supplied local ZIP), validates its SHA-256, extracts into a protected versioned directory, and prepares a validated INI. |
| Validate before cutover | Tests the new CGI binary and configured PHP extension/module compatibility. Captures a live baseline for eligible affected applications. |
| Make a bounded IIS change | Creates an IIS configuration backup, records a transaction plan, updates the relevant central FastCGI and handler mappings via the native IIS configuration API, and recycles affected active pools rather than restarting all of IIS. |
| Verify actual behavior | Uses short-lived token-gated local probes, version/INI/module evidence, existing entrypoint HTTP comparison and CGI process-to-pool evidence. |
| Handle failure | Designed to restore transaction-owned settings on verification failure or interrupted cutover, retain evidence, and quarantine failed targets. Conflicting or unsafe recovery states require manual review. |
| Report concisely | One explicit status output for RMM, plus a protected log, transaction state and structured, per-run CSV evidence. |

## How it works

```mermaid
flowchart TD
    A["Discover configured IIS runtimes"] --> B{"Eligible standalone PHP?"}
    B -->|No or ambiguous| C["Baseline met / manual review"]
    B -->|Yes| D["Baseline live CGI and HTTP checks"]
    D --> E["Fetch pinned ZIP, verify SHA-256"]
    E --> F["Stage runtime and test extension parity"]
    F --> G{"Preflight passed?"}
    G -->|No| C
    G -->|Yes| H["Backup and journal scoped IIS cutover"]
    H --> I["Switch mappings and recycle affected pools"]
    I --> J{"Live CGI, HTTP and process checks pass?"}
    J -->|Yes| K["Record PATCHED / REMEDIATED"]
    J -->|No| L["Attempt scoped rollback; quarantine or recovery review"]
    K --> M["Next run: recognize pinned baseline"]
    L --> N["Inspect transaction state and report"]
```

The original PHP directory is preserved. This is deliberate: IIS can be switched to a separately staged runtime without first overwriting the currently working one. Old on-disk copies must be assessed and remediated separately; a version-based inventory or scanner can still flag them.

## Quick start

### Prerequisites

- An authorized Windows administrator or RMM agent running as SYSTEM; use native **64-bit Windows PowerShell** on x64 Windows.
- IIS with CGI/FastCGI enabled, centrally registered standalone Windows PHP NTS, and eligible application/pool mappings.
- The required Microsoft Visual C++ runtime for the selected PHP build, usable IIS configuration tooling, and enough local disk space.
- Access to the official PHP download host, or the exact official ZIP in a local approved directory. A missing required component or incompatible environment can cause a safe refusal.
- An independently verified backup/recovery strategy, appropriate change authorization, and application-specific smoke tests.

The script includes legacy-compatible PowerShell/.NET code paths, WMIC preference with CIM/WMI fallback, legacy archive extraction, and a read-only `schtasks /Query /TN ... /XML` fallback for protected task files. These are intended compatibility paths; **only the Windows PowerShell 5.1 fixture described below has been demonstrated in the supplied test evidence.**

### 1. Clone and audit

```powershell
git clone https://github.com/palamudin/PHP-Remediator.git
cd PHP-Remediator
```

Open the remediation script and change the settings at the top:

```powershell
$Mode = 'Audit'
$PackageDirectory = ''
$ClearQuarantine = $false
$ShowProgress = $true
```

From an elevated native Windows PowerShell session:

```powershell
.\PHP-IIS-FastCGI-Remediation-V2.2-RMM-Reviewed.ps1
```

Audit enumerates metadata and mappings without changing IIS or creating executable web probes. It can create protected local reporting/state directories and evidence. It does **not** establish live application compatibility.

### 2. Review, then remediate

Inspect the audit output and per-run evidence. Review every blocked candidate and confirm that the runtime/package choice and application maintenance arrangements are appropriate.

On an authorized test or pilot machine, switch to:

```powershell
$Mode = 'Remediate'
$PackageDirectory = ''
$ClearQuarantine = $false
$ShowProgress = $true
```

Run the same script again. No interactive input is expected. Use an approved execution-policy mechanism if your environment requires one; do not weaken organizational script policies.

### 3. Verify independently and repeat

Confirm the **real application's** health with its owner: HTTP paths, authentication, database operations and other relevant functions. A CLI version check is not sufficient. Re-run the script to validate that already-patched mappings return the pinned-baseline result without unnecessary staging or pool recycling.

### Operating modes

| Mode | Behavior |
| --- | --- |
| `Audit` | Inspect IIS candidate eligibility and coverage without IIS mutation. |
| `Remediate` **(shipped default)** | Process eligible candidates; recover an unresolved cutover first if one exists. |
| `Status` | Read local status/journal state. Does not perform a fresh health check. |
| `Recover` | Attempt recovery of an existing interrupted transaction; does not start a new upgrade. |

Set `$PackageDirectory` to an absolute local folder containing the exact pinned ZIP if downloads are unavailable. Leave `$ClearQuarantine = $false`; clearing a previous rollback quarantine requires investigation and a deliberate retry decision.

## Pinned package baseline

These are the script's **dated package targets**, not a claim that they are the newest or sufficient for every CVE when you run it.

| PHP branch | Target | Build | Architecture |
| --- | --- | --- | --- |
| 8.2 | 8.2.37 | VS16 NTS | x86 / x64 |
| 8.3 | 8.3.38 | VS16 NTS | x86 / x64 |
| 8.4 | 8.4.29 | VS17 NTS | x86 / x64 |
| 8.5 | 8.5.14 | VS17 NTS | x86 / x64 |
| 8.6 | 8.6.1 | VS18 NTS | x86 / x64 |

The pins are dated 17 December 2026. The script has an explicit PHP 8.2 end-of-life gate beginning 1 January 2027 UTC; it does not automatically migrate that branch. New releases require a deliberate update of the version, compiler/architecture and official SHA-256 pins, followed by validation. Do not bypass a failed hash check.

Official references: [PHP for Windows](https://windows.php.net/download/) · [PHP supported versions](https://www.php.net/supported-versions.php) · [IIS installation guidance](https://www.php.net/manual/en/install.windows.iis.php).

## RMM integration

The output contract is designed for ConnectWise RMM and is also usable by other RMM platforms that capture PowerShell stdout.

1. Create a text/textarea device custom field **PHP Remediation Status**.
2. Add a PowerShell execution step containing the reviewed script. Run as SYSTEM/native PowerShell; first pilot in `Audit` mode.
3. For unattended execution leave `$ShowProgress = $false` and `$ClearQuarantine = $false`. Set `$Mode = 'Remediate'` only after approval.
4. Configure the script step timeout to **10,000 seconds** (the script's normal internal budget is 8,500 seconds, with separate recovery logic).
5. Add a **Set Custom Field** step immediately after the script and set its value to **`%output%`** in CW RMM.

**The text, not the exit code, is the outcome.** Handled failures intentionally exit zero so the subsequent custom-field action can run. A normal completion emits one explicit status line (limited to 240 characters); a killed script or failed field action may leave an old field value. Reconcile with the protected journal and report. Do not interpret an RMM execution success as a successful patch.

### Reading the result

| Status prefix | Meaning / action |
| --- | --- |
| `REMEDIATED` | Eligible IIS runtime(s) changed and script verification completed. Run application UAT; old files remain. |
| `IIS BASELINE MET` | Inspected eligible mappings meet the pinned baseline; this is not whole-disk inventory or a current CVE assessment. |
| `AUDIT - ACTION NEEDED` | Eligible and/or blocked candidates; review evidence before approving changes. |
| `NOT APPLICABLE` | No applicable IIS installation or PHP mapping found within the inspected scope. |
| `MANUAL REVIEW` / `PARTIAL - REVIEW` | Some candidate or coverage issue remains. Inspect the detailed report and act on the reason. |
| `ROLLED BACK - QUARANTINED` / `ROLLED BACK - REVIEW` | Rollback outcome reported; inspect health, transaction records and quarantine before retry. |
| `RECOVERY REQUIRED` | Unresolved cutover or recovery conflict; investigate before any further deployment. |
| `BUSY` / `* FAILED*` | Another run may be active or the operation failed; check the protected local evidence. |

### Local evidence

The script stores its protected state under:

```text
%ProgramFiles%\RMM-PHPRemediation\
  Remediation.log
  status.txt
  quarantine.xml                 (when recorded)
  remediation.lock
  reports\remediation-*.csv
  runtimes\php-<version>-<transaction>\
  tx-<transaction>\
```

Check the machine from an elevated session:

```powershell
$root = Join-Path $env:ProgramFiles 'RMM-PHPRemediation'
Get-Content (Join-Path $root 'status.txt')
Get-Content (Join-Path $root 'Remediation.log') -Tail 80
Get-ChildItem (Join-Path $root 'reports') -Filter '*.csv' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 3
```

For older PowerShell, replace `-Tail 80` with piping the content to `Select-Object -Last 80`.

CSV rows record per-run events, runtime/app mappings, phase, outcome and verification context, not just one row per host. Use the run and transaction IDs to correlate evidence. A missing `RUN_END` requires investigation. Keep local reports, customer paths, backups and transaction data private; share only sanitized evidence.

## Demonstrated test (19 December 2026)

An isolated Windows 11 lab VM, native Windows PowerShell **5.1.22621.3880**, a single standalone **PHP 8.4.27 x64 NTS** runtime, one IIS application's pool, and `mbstring` enabled.

| Observed evidence | Result |
| --- | --- |
| IIS fixture before upgrade | `FIXTURE_OK \| 8.4.27 \| cgi-fcgi \| mbstring=on` |
| Protected task read via Scheduler XML fallback | Passed |
| Official 8.4.29 ZIP integrity check and staging | Passed |
| Baseline and post-cutover live module count | 29 → 29 |
| Live CGI + INI/module + entrypoint HTTP checks | Passed |
| Process evidence | Old CGI absent; new CGI observed in 1 woken pool |
| Independent HTTP fixture after upgrade | `FIXTURE_OK \| 8.4.29 \| cgi-fcgi \| mbstring=on` |
| Repeated run | `IIS BASELINE MET`, no new cutover logged |
| Elapsed time between first and last log lines | ~6.86 s remediation; ~0.27 s repeat |

Example output:

```text
REMEDIATED | Patched=1 (8.4.27->8.4.29) Compliant=0 | Legacy binaries remain
IIS BASELINE MET | Pinned baseline=1 (8.4.29); disk inventory separate
```

Timing is specific to this small VM fixture, not a performance guarantee. The test is an actual live IIS execution, not just static code review, but it is not exhaustive. The [acceptance matrix](docs/Pilot-Test-Matrix.md) records the demonstrated cases and lists outstanding tests, including SYSTEM/RMM execution, legacy platform compatibility, hash failure, failed post-cutover verification, interrupted transaction recovery, concurrent changes, multiple installations/pools and application-specific UAT.

### Reproduce on a disposable VM

> [!CAUTION]
> The lab installer **intentionally installs an outdated PHP build** and enables IIS/FastCGI. Use only a disposable, isolated Windows 11 x64 VM. Never run it on production systems or expose the fixture publicly. Take a VM checkpoint before setup and before the fix.

Run from elevated Windows PowerShell 5.1:

```powershell
.\lab\Install-PHP-8.4.27-IIS-Lab.ps1
```

The installer may require a reboot after installing IIS or the Visual C++ redistributable; restart and rerun if instructed. It refuses existing lab directories/site/pool rather than overwriting them. It configures a dedicated loopback-only test site on port 8084.

```powershell
(Invoke-WebRequest -UseBasicParsing 'http://127.0.0.1:8084/index.php').Content
```

Expect `FIXTURE_OK | 8.4.27 | cgi-fcgi | mbstring=on`. Then set `$ShowProgress = $true`, audit and run the remediator in `Remediate` mode. Repeat the HTTP request; expect **8.4.29** with `cgi-fcgi` and `mbstring=on`. Run remediation once more; expect `IIS BASELINE MET`.

Restore the VM checkpoint after the test. Do not reuse the intentional vulnerable installation for actual workloads.

## Scope and limitations

- **In scope:** known standalone Windows PHP NTS, centrally registered IIS FastCGI mappings, same-branch pinned updates where all safety checks pass.
- **Out of scope:** Apache/mod_php, other web servers, vendor or product-bundled PHP, PHP 5/7 or other migration cases, unsupported build/extension combinations, distributed or ambiguous IIS mappings, and disk-wide PHP inventory or removal.
- PHP packages and application-specific extension configurations vary. Do not assume a successful fixture means a customer's web application will work; HTTP and module parity are limited signals.
- IIS commits, recycles and temporary health-check endpoints are real changes. The recovery journal, restricted probes and quarantine reduce risk but cannot guarantee recovery from arbitrary corruption, concurrent changes, permission or infrastructure failures.
- Old binaries are intentionally retained; investigate and separately remove/update obsolete copies after dependency and rollback review. `IIS BASELINE MET` is not equivalent to `all PHP on this machine is secure`.
- If an eligibility or safety check fails on your environment, collect sanitized diagnostics and adapt/test the script appropriately. Do not simply bypass safety checks. Each operator is responsible for validation on their own estate.

## Repository contents

```text
PHP-Remediator/
  README.md
  PHP-IIS-FastCGI-Remediation-V2.2-RMM-Reviewed.ps1
  lab/
    Install-PHP-8.4.27-IIS-Lab.ps1
  docs/
    Pilot-Test-Matrix.md
  SHA256SUMS
```

The remediator is published byte-for-byte from the successful pilot revision; the checksum manifest identifies that script and the companion lab installer. No customer inventory, credentials, PHP binaries, or runtime logs are included.

## Feedback

When reporting an issue, include Windows/IIS and PowerShell versions, execution context (elevated local vs SYSTEM), PHP version/architecture/build, status output, sanitized relevant log lines, and steps to reproduce in a lab. Use the [pilot matrix](docs/Pilot-Test-Matrix.md) to distinguish an observed failure from an untested scenario. Never paste customer configuration, secrets or full unsanitized transaction reports.
