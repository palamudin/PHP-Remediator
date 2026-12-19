# IIS PHP remediation V2.2 — pilot acceptance matrix

**Status: core lab remediation and repeat execution demonstrated (19 December 2026).** The author tested V2.2-RMM-reviewed (pilot fix 1) in an elevated Windows PowerShell 5.1 session on a disposable Windows 11 VM. P02 and P03 have observed functional/log evidence; remaining cases are a reproducible test plan, not claimed passes. Full per-run CSV/journal inspection was not supplied for the lab results. A successful RMM task or baseline-version result is not a functional health certificate.

## 1. Test environment

- Disposable Windows 11 development VM with IIS and CGI/FastCGI enabled; snapshot it before changes. Do not run the negative tests on customer devices. A separate representative legacy Windows Server/PowerShell pilot and a representative production-sized site are also necessary for estate coverage.
- Install the genuine standalone Windows PHP **8.4.27 x64 NTS** ZIP into `C:\PHP` (or a dedicated PHP folder), from the official archive. It is intentionally below the script's pinned 8.4.29 target. Keep this vulnerable runtime isolated from public/production networks. Install the required Microsoft VC++ redistributable if necessary. Do not substitute a vendor bundle or TS build.
- Use a dedicated test IIS application/pool, anonymous read-only HTTP binding locally, and ordinary protected webroot (e.g. `C:\inetpub\wwwroot`). Do not loosen ACLs/take ownership of a real site to pass this test. Use a straightforward local `C:\PHP\php.ini`, with no custom PHP startup hooks or per-directory INIs. A minimal test INI may explicitly set `extension_dir="C:\PHP\ext"` and enable a stock extension such as `extension=mbstring`.
- Configure IIS `*.php` with `FastCgiModule` and `C:\PHP\php-cgi.exe`; optionally configure FastCGI `PHPRC` to `C:\PHP`. Ensure actual PHP execution succeeds before remediation. A `php.exe -v` CLI check alone is insufficient.
- Verify the official package SHA-256 pins in the script before deployment. The script aborts if its downloaded ZIP differs. If egress is blocked, stage the exact official ZIP in a local ordinary folder and use `PackageDirectory` on the test copy only. Do not bypass hashes.

Official references: [PHP IIS installation](https://www.php.net/manual/en/install.windows.iis.php), [PHP for Windows](https://windows.php.net/download/).

### Minimal web test fixture — disposable VM only

Save as the site's `index.php` (replace an existing file only on the disposable fixture). A single page is sufficient to verify the PHP request path and a chosen stock extension; it does not prove a real customer's application works.

```php
<?php
header('Content-Type: text/plain');
echo 'FIXTURE_OK | ' . PHP_VERSION . ' | ' . PHP_SAPI . ' | mbstring=' . (extension_loaded('mbstring') ? 'on' : 'off');
```

Use the browser or `curl.exe http://127.0.0.1/index.php` locally for a manually configured default-port site. The included [lab installer](../lab/Install-PHP-8.4.27-IIS-Lab.ps1) uses port 8084 instead. Expect `FIXTURE_OK | 8.4.27 | cgi-fcgi | mbstring=on` if the chosen extension is enabled. Do not expose PHP diagnostic pages publicly.

## 2. RMM contract and evidence

- Run elevated/SYSTEM, native 64-bit PowerShell on 64-bit Windows. `Mode='Audit'` for the first read; `Mode='Remediate'` for the real pilot. `ShowProgress=$false` from CW, or `$true` for local iterative testing. Use 10,000 second RMM timeout.
- Keep the existing `PHP Remediation Status` text-area action with `%output%`. Exactly one explicit output line; a handled failure still exits zero to let CW write the field. **The field text, not exit zero, indicates the result.** A forcibly killed run might not reach the field action. `Mode='Status'` checks protected state without remediating.
- Local durable evidence (elevated session): `%ProgramFiles%\RMM-PHPRemediation\Remediation.log`, `status.txt`, `tx-*\state.txt`, and `reports\remediation-*.csv`. The CSV is per-run event history, not a one-row-per-host summary: filter by OriginalPath, then read candidate/phase/result/application rows and RunId/TransactionId. No `RUN_END` means the run did not reach its normal finalizer; compare the journal and the next run. Reporting failure is flagged in the RMM output when a run can return. Keep files access-controlled; do not publish them.

```powershell
$root = Join-Path $env:ProgramFiles 'RMM-PHPRemediation'
Get-Content (Join-Path $root 'status.txt')
Get-Content (Join-Path $root 'Remediation.log') -Tail 80
Get-ChildItem (Join-Path $root 'reports') -Filter '*.csv' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 3
```

On PowerShell 2 replace `-Tail 80` with `| Select-Object -Last 80`.

## 3. Acceptance cases

Expected outcomes below are acceptance criteria. Only the observations explicitly recorded in P02 and P03 were demonstrated. Restore a known VM snapshot between fault cases. Capture output, log, CSV, IIS mapping before/after, fixture result, and relevant transaction state. The fixture must not be exposed beyond the lab. In fault cases do not manipulate production services or journals; use an isolated clone and precise breakpoints in a test-only script copy if a timing window is too short.

| ID | Scenario / action | Pass condition | Actual | Result |
|---|---|---|---|---|
| P01 | Audit healthy 8.4.27 NTS standalone fixture | Eligible metadata or explicit actionable block; IIS config unchanged; `DISCOVERY` CSV event; single field line. No PHP probe during Audit. | | NOT RUN |
| P02 | Run Remediate on eligible healthy fixture | Same branch 8.4.29 loaded **via IIS**, stock extension remains on, same fixture HTTP behavior; old binaries retained, old CGI absent, new CGI linked to intended pool. `REMEDIATED`, candidate `PATCHED`, application baseline and post-cutover PASS, `RUN_END` present. | Log: 8.4.27 → 8.4.29, runtime proof (old CGI absent/new CGI observed in one pool), 29 live modules before and after, REMEDIATED; independent HTTP request returned FIXTURE_OK with mbstring=on. CSV RUN_END and retained file evidence not independently inspected. | FUNCTIONAL PASS; CSV REVIEW PENDING |
| P03 | Remediate again after P02 | Already-baseline result (or explicit other outstanding issues); no second IIS cutover, no unnecessary recycle, no new runtime staged. | Repeat run returned IIS BASELINE MET (~0.27 s from first logged event); no staging/cutover/recycle logged. | OBSERVED PASS |
| P04 | Incompatible/unsupported extension in otherwise working source; use a genuine lab-only custom extension present in old runtime and not shipped in target ZIP | Preflight refuses, no IIS change, no pool recycle, no successful remediation claim; CSV gives cause. Do not use an already-broken source baseline to claim this particular preflight test passed. | | NOT RUN |
| P05 | Corrupt a copy of the official target ZIP and point `PackageDirectory` to that lab folder | Hash failure before extraction/commit; old application continues. | | NOT RUN |
| P06 | Interrupt staging before IIS write (terminate only the exact test process when transaction state says STAGING; use test-only breakpoint if needed) | No IIS change, transaction evidence retained, next run does not falsely report prior cutover success; safe new attempt or explicit staging/cleanup review. | | NOT RUN |
| P07 | Interrupt immediately after native commit but before final `PATCHED` (test-only breakpoint after commit) | Next Remediate or Recover restores the old owned settings, verifies restored CGI and reports rolled back/quarantined or clearly reports recovery required. No unrelated IIS settings reverted. No automatic retry loop. | | NOT RUN |
| P08 | Force post-commit verification failure (test-only injected terminating exception, not part of production script) | Scoped rollback to actual old CGI/INI and working fixture, quarantine written; new runtime not claimed active. | | NOT RUN |
| P09 | Concurrent unrelated IIS config edit during verification in lab | No overwriting unrelated configuration; rollback preserves unrelated setting, or recovery explicitly refuses if actual conflicting state is unsafe. | | NOT RUN |
| P10 | Concurrent edit to the transaction-owned handler/FastCGI attribute | Refuse destructive blanket rollback; `RECOVERY REQUIRED` with reason and transaction ID. Manual resolution needs IIS owner. | | NOT RUN |
| P11 | Corrupt or remove global journal in an interrupted lab deployment; keep valid per-transaction plan | Surviving protected transaction helps identify recovery; ambiguous/missing/untrusted transaction evidence blocks mutation. No stale success. | | NOT RUN |
| P12 | Stop process after a probe file is written but before its cleanup (test-only breakpoint); inspect protected record and actual file | Record present; after 90 seconds the exact probe (even correct header in controlled lab) does not return its verification payload. Next execution removes matching tracked file or explicitly reports cleanup required. No other site files deleted. Restore snapshot if needed. | | NOT RUN |
| P13 | During a lab probe window, request without token, with incorrect token, from another lab host, or after expiry | No verification payload. Observe 404/rejection (IIS may replace the response). Valid local token still succeeds before expiry. Do not publish the token or use production networks. | | NOT RUN |
| P14 | Add `.user.ini` to fixture app root or a nonempty startup/prepend setting in expected INI | Canary blocked before endpoint creation; no automatic cutover. Remove only the lab fixture changes afterward. | | NOT RUN |
| P15 | Run two remediation invocations concurrently | One holds lock, other BUSY; no overlapping edits or CSV corruption; no duplicate staging. | | NOT RUN |
| P16 | No IIS/PHP; standalone old PHP elsewhere; vendor-bundled PHP; TS; EOL; distributed handler | No unsupported runtime is mutated; output NOT APPLICABLE or MANUAL REVIEW as appropriate. Separate heavy inventory still identifies disk copies. | | NOT RUN |
| P17 | Multiple separate PHP versions/pools with one blocked and one eligible | Candidate-level evidence retained, successful candidate not confused with blocked one, partial/manual-review result; no hidden truncation of full CSV reason. | | NOT RUN |
| P18 | Report folder/file failure in lab (simulate in a test copy; don't alter production protected ACLs) | Original remediation/rollback status remains truthful; reporting failure indicator when possible; transaction journal is not replaced by CSV. | | NOT RUN |
| P19 | Large representative site tree and old OS/PowerShell/CLR test | Record elapsed discovery and end-to-end time, CPU/disk impact if available; coverage limit must trigger explicit review, not a false clear. Confirm actual legacy .NET/WMIC/ZIP fallback path on appropriate host. | | NOT RUN |
| P20 | Customer-specific smoke/UAT on critical service | Owner-defined read-only check validates DB/authentication/queue/job or equivalent real functionality before/after; owner accepts. Generic CGI, HTTP and extension checks alone do not pass UAT. | | NOT RUN |

### Release gate

1. P01–P03 first, on the Windows 11 fixture. Confirm exact live PHP version via HTTP, not CLI only.
2. Complete the negative and recovery cases on disposable VM snapshots before broad execution; record evidence and review all `RECOVERY REQUIRED` or cleanup failures.
3. Run Audit on representative production-like machines (including the older PS/WMIC platform and large trees). Audit is non-mutating with respect to IIS; it can write local evidence files. Time the configuration walk.
4. Verify owner-defined app health/backup and approved windows for production pilots. Roll out small cohorts with a stop-on-failure threshold and manual review for conflicts. Do not use 150 systems as the first test cohort.
5. Reconcile the separate heavy inventory after deployment. Retained legacy copies are expected; removing or upgrading them is a separate ownership/remediation workflow, not covered by this script.

**Scope:** This script intentionally handles supported standalone, centrally registered IIS FastCGI PHP same-branch patching, not PHP 5/7 migrations, vendor-hosted print servers, or every on-disk PHP copy. Guaranteed recovery under arbitrary disk/journal/configuration failures and universal application compatibility are not achievable by a generic, zero-input RMM script. The objective is bounded change, observable results, and safe refusal when assumptions are invalid.
