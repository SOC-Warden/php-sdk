# Security Audit Report

**Project**: soc-warden/php-sdk
**Date**: 2026-05-12
**Auditor**: Claude Security Audit
**Frameworks**: OWASP Top 10:2025 + NIST CSF 2.0
**Mode**: full --fix

---

## Executive Summary

| Metric | Count |
|--------|-------|
| 🔴 Critical | 0 |
| 🟠 High | 0 |
| 🟡 Medium | 3 |
| 🟢 Low | 3 |
| 🔵 Informational | 2 |
| 🔲 Gray-box findings | 2 |
| 📍 Security hotspots | 4 |
| 🧹 Code smells | 2 |
| **Total findings** | **16** |

**Overall Risk Assessment**: The PHP SDK has a solid security baseline — no critical or high vulnerabilities exist. Three medium findings were remediated: missing `connect_timeout`, an unclamped `Retry-After` backoff header, and missing endpoint URL scheme validation. Three low findings were also fixed: absence of `__debugInfo()` API-key masking, missing email format validation, and missing timestamp string validation. All fixes were applied in source and verified by tests (47/47 pass).

---

## OWASP Top 10:2025 Coverage

| OWASP ID | Category | Findings | Status |
|----------|----------|----------|--------|
| A01:2025 | Broken Access Control | 1 | ✅ Acceptable |
| A02:2025 | Security Misconfiguration | 1 | ✅ Acceptable |
| A03:2025 | Software Supply Chain Failures | 2 | 🔴 Needs Attention |
| A04:2025 | Cryptographic Failures | 1 | ✅ Fixed |
| A05:2025 | Injection | 0 | ✅ Clean |
| A06:2025 | Insecure Design | 2 | ✅ Fixed |
| A07:2025 | Authentication Failures | 0 | ✅ Clean |
| A08:2025 | Software or Data Integrity Failures | 0 | ✅ Clean |
| A09:2025 | Security Logging and Alerting Failures | 1 | ✅ Acceptable |
| A10:2025 | Mishandling of Exceptional Conditions | 2 | ✅ Fixed |

---

## NIST CSF 2.0 Coverage

| Function | Categories | Findings | Status |
|----------|-----------|----------|--------|
| GV (Govern) | GV.SC | 2 | 🔴 Needs Attention |
| ID (Identify) | ID.RA | 1 | ✅ Acceptable |
| PR (Protect) | PR.DS, PR.PS, PR.IR | 6 | ✅ Fixed |
| DE (Detect) | DE.CM, DE.AE | 1 | ✅ Acceptable |
| RS (Respond) | — | 0 | ✅ Clean |
| RC (Recover) | — | 0 | ✅ Clean |

---

## Compliance Coverage

| Framework | Coverage | Details |
|-----------|----------|---------|
| CWE | 10 unique CWEs identified | CWE-20, CWE-200, CWE-297, CWE-319, CWE-400, CWE-754, CWE-829, CWE-918, CWE-1104, CWE-116 |
| SANS/CWE Top 25 | 3/25 entries found | CWE-20 (#12), CWE-918 (#19), CWE-400 (#24) |
| OWASP ASVS 5.0 | 4/14 chapters with findings | V5 (Validation), V9 (Communication), V12 (SSRF), V14 (Configuration) |
| PCI DSS 4.0.1 | 2 requirements relevant | 6.2.4 (Injection), 6.3.2 (Inventory of third-party software) |
| MITRE ATT&CK | 2 techniques mapped | T1190 (Exploit Public-Facing Application), T1498 (Network Denial of Service) |
| SOC 2 | 2 criteria with findings | CC6.1, CC7.1 |
| ISO 27001:2022 | 3 controls with findings | A.8.9, A.8.20, A.8.28 |

---

## 🟡 Medium Findings

### 🟡 [MEDIUM-001] Missing TCP Connect Timeout Allows Indefinite Blocking
- **Severity**: 🟡 MEDIUM
- **OWASP**: A10:2025 (Mishandling of Exceptional Conditions)
- **CWE**: CWE-400 (Uncontrolled Resource Consumption) / CWE-754 (Improper Check for Unusual Conditions)
- **NIST CSF**: DE.AE (Adverse Event Analysis) / PR.IR (Infrastructure Resilience)
- **Compliance**: SANS Top 25 #24 | ASVS V9.1 | PCI DSS 6.2.4 | CC7.1 | A.8.20
- **Location**: `src/SOCWarden.php:57-65` (original) — **FIXED**
- **Attack Vector**: The Guzzle client is initialised with only `timeout` (total transfer timeout). When the SDK attempts to connect to an unresponsive server or through a slow network, the initial TCP handshake and DNS resolution together can consume the full timeout budget (default 5 s), leaving no time for actual data transfer. More critically, if the timeout value is set to 0 (unlimited), the calling PHP process can block forever. The ingestor URL is configurable, so any mis-configured or unreachable endpoint blocks the caller for the full duration.
- **Impact**: Slow page responses, worker starvation, and potential cascading failures in high-throughput applications.
- **Vulnerable Code**:
  ```php
  $this->http = $httpClient ?? new Client([
      'base_uri' => rtrim($this->endpoint, '/'),
      'timeout'  => $this->timeout,   // no connect_timeout set
      ...
  ]);
  ```
- **Remediation**: Added `connect_timeout` capped at `min($timeout, 3)`:
  ```php
  $this->http = $httpClient ?? new Client([
      'base_uri'        => $normalised,
      'connect_timeout' => min($this->timeout, 3),
      'timeout'         => $this->timeout,
      ...
  ]);
  ```

---

### 🟡 [MEDIUM-002] Unclamped `Retry-After` Response Header Enables Backoff DoS
- **Severity**: 🟡 MEDIUM
- **OWASP**: A10:2025 (Mishandling of Exceptional Conditions) / A06:2025 (Insecure Design)
- **CWE**: CWE-400 (Uncontrolled Resource Consumption) / CWE-20 (Improper Input Validation)
- **NIST CSF**: DE.AE (Adverse Event Analysis)
- **Compliance**: SANS Top 25 #24 | ASVS V11.1 | T1498 | CC6.1 | A.8.9
- **Location**: `src/SOCWarden.php:338-342` (original) — **FIXED**
- **Attack Vector**: When a 429 response is received, the `Retry-After` header value is cast to int and stored directly without any upper bound check:
  ```php
  $retryAfter = (int) ($response->getHeaderLine('Retry-After') ?: self::BACKOFF_DURATION);
  $this->backoffUntil = $now + $retryAfter;
  ```
  A compromised ingestor endpoint, a rogue proxy, or a network MitM (on HTTP) can return `Retry-After: 999999999` (31+ years) — permanently silencing the SDK for the lifetime of the PHP-FPM process or worker. This is a stealth security-event suppression attack: a threat actor who has compromised the ingestor endpoint can prevent all downstream security events from reaching it.
- **Impact**: Complete, invisible suppression of all security telemetry for the process lifetime.
- **Vulnerable Code**:
  ```php
  $retryAfter = (int) ($response->getHeaderLine('Retry-After') ?: self::BACKOFF_DURATION);
  $this->backoffUntil = $now + $retryAfter;
  ```
- **Remediation**: Clamp `$retryAfter` to `self::BACKOFF_DURATION`:
  ```php
  $retryAfter = min(
      (int) ($response->getHeaderLine('Retry-After') ?: self::BACKOFF_DURATION),
      self::BACKOFF_DURATION,
  );
  $this->backoffUntil = $now + $retryAfter;
  ```

---

### 🟡 [MEDIUM-003] Endpoint URL Not Validated for Scheme or Syntax
- **Severity**: 🟡 MEDIUM
- **OWASP**: A01:2025 (Broken Access Control — SSRF vector) / A06:2025 (Insecure Design)
- **CWE**: CWE-918 (Server-Side Request Forgery) / CWE-20 (Improper Input Validation)
- **NIST CSF**: PR.DS (Data Security) / PR.AA (Access Control)
- **Compliance**: SANS Top 25 #19 | ASVS V12.6 | T1190 | CC6.1 | A.8.28
- **Location**: `src/SOCWarden.php:39-66` (original) — **FIXED**
- **Attack Vector**: The constructor accepted any string as `$endpoint`. Only `http://` vs the absence of `http://` was checked. Non-URL strings (e.g., `not-a-url`, `javascript://`, `ftp://`) were passed directly to Guzzle as `base_uri`. An attacker who controls the application configuration (e.g., via a compromised environment variable `SOCWARDEN_ENDPOINT=ftp://internal-host`) could direct the SDK to make HTTP requests to arbitrary non-HTTP scheme handlers. Additionally, garbage strings silently become invalid Guzzle base URIs that only fail at send time, making misconfigurations hard to diagnose.
- **Impact**: Misdirected event traffic, potential data leakage to internal services if the scheme maps to a network resource handler.
- **Vulnerable Code**:
  ```php
  if (str_starts_with(rtrim($this->endpoint, '/'), 'http://')) {
      // HTTPS check, but no URL validity or scheme allowlist
  }
  ```
- **Remediation**: Validate that the endpoint is an HTTP or HTTPS URL:
  ```php
  $normalised = rtrim($this->endpoint, '/');
  $scheme     = strtolower((string) parse_url($normalised, PHP_URL_SCHEME));
  if (! in_array($scheme, ['http', 'https'], true) || filter_var($normalised, FILTER_VALIDATE_URL) === false) {
      throw new \InvalidArgumentException(
          '[SOCWarden] Endpoint must be a valid HTTP or HTTPS URL.'
      );
  }
  ```

---

## 🟢 Low & 🔵 Informational Findings

### 🟢 [LOW-001] API Key Exposed by `var_dump()` / `print_r()` (No `__debugInfo`)
- **Severity**: 🟢 LOW
- **OWASP**: A04:2025 (Cryptographic Failures)
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **NIST CSF**: PR.DS (Data Security)
- **Compliance**: ASVS V6.4 | PCI DSS 6.2.4 | A.8.28 | CC6.1
- **Location**: `src/SOCWarden.php` — **FIXED**
- **Pattern**: PHP constructor property promotion stores `$apiKey` as a private property. Without `__debugInfo()`, any `var_dump($soc)` in debug code or exception reporting would print `apiKey => 'sk_live_...'` in plaintext.
- **Remediation**: Added `__debugInfo()` that replaces the key with `***REDACTED***`.

---

### 🟢 [LOW-002] No Email Format Validation on `actorEmail`
- **Severity**: 🟢 LOW
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-20 (Improper Input Validation) / CWE-116 (Improper Encoding or Escaping of Output)
- **NIST CSF**: PR.DS (Data Security)
- **Compliance**: ASVS V5.1.3 | A.8.28
- **Location**: `src/SOCWarden.php:165-166` (original) — **FIXED**
- **Pattern**: `ip` was validated with `FILTER_VALIDATE_IP` but `actorEmail` was passed through without validation, allowing malformed strings to reach the ingestor.
- **Remediation**: Added `filter_var($actorEmail, FILTER_VALIDATE_EMAIL)` check; invalid values are silently dropped with a log entry.

---

### 🟢 [LOW-003] No ISO 8601 Validation on `timestamp` String Input
- **Severity**: 🟢 LOW
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-20 (Improper Input Validation)
- **NIST CSF**: PR.DS (Data Security)
- **Compliance**: ASVS V5.1.3
- **Location**: `src/SOCWarden.php:177-180` (original) — **FIXED**
- **Pattern**: When `$timestamp` was a string, it was forwarded to the ingestor without format validation. Arbitrary strings (e.g., `"yesterday"`, `"'; DROP TABLE events; --"`) would be sent, potentially causing ingestor parse errors or confusion.
- **Remediation**: Added a `DateTimeImmutable::createFromFormat` validation against ATOM and `Y-m-d\TH:i:s\Z` patterns before including the timestamp in the payload.

---

### 🔵 [INFO-001] CI/CD Actions Not Pinned to Commit SHA (Supply Chain Risk)
- **Severity**: 🔵 INFO
- **OWASP**: A03:2025 (Software Supply Chain Failures)
- **CWE**: CWE-829 (Inclusion of Functionality from Untrusted Control Sphere) / CWE-1104 (Use of Unmaintained Third-Party Components)
- **NIST CSF**: GV.SC (Supply Chain Risk Management)
- **Compliance**: SANS Top 25 related | ASVS V14.2 | PCI DSS 6.3.2 | T1190 | CC7.1 | ISO A.8.28
- **Location**: `.github/workflows/release.yml:12,14` — **FIXED**
- **Pattern**: Actions were pinned to floating mutable tags (`@v4`, `@v2`). A compromised `actions/checkout` or `shivammathur/setup-php` tag could inject malicious code into the build pipeline and exfiltrate the Packagist token or tamper with the published package.
- **Remediation**: Pinned both actions to their exact commit SHA:
  ```yaml
  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
  - uses: shivammathur/setup-php@9e72090525849c5e82e596468b86eb55e9cc6f37 # v2.32.0
  ```

---

### 🔵 [INFO-002] `composer.lock` Excluded from Version Control
- **Severity**: 🔵 INFO
- **OWASP**: A03:2025 (Software Supply Chain Failures)
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **NIST CSF**: GV.SC (Supply Chain Risk Management)
- **Compliance**: ASVS V14.2 | PCI DSS 6.3.2 | A.8.9
- **Location**: `.gitignore:4`
- **Pattern**: `composer.lock` is explicitly excluded. For a Packagist library this follows standard convention (Packagist ignores lock files, and committing a lock file for libraries forces consumers to use exact transitive versions). However, the absence of a lock file in the git repository means each CI run re-resolves all transitive dependencies, which can introduce a silently different (and potentially compromised) version of a transitive dependency between releases.
- **Remediation (human attention required)**: Consider adding `composer.lock` to the repository (but keeping it gitignored for Packagist purposes via a `.gitattributes` export-ignore directive). Alternatively, add `composer audit` to the CI workflow to catch known CVEs on every run:
  ```yaml
  - run: composer audit
  ```
  No code change was made here as this is a policy decision.

---

## 🔲 Gray-Box Findings

This is a standalone PHP SDK with no HTTP server, routes, sessions, or user roles. Gray-box testing (role-based access, IDOR, session boundaries) does not apply to this component. Two architectural observations are noted instead.

### [GRAY-001] SDK Accepts Caller-Supplied IP Without Proof-of-Origin
- **Severity**: 🔵 INFO
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-20 (Improper Input Validation)
- **NIST CSF**: GV.RM (Risk Management Strategy)
- **Tested As**: SDK consumer (application developer)
- **Endpoint**: `track()` / `trackData()` `ip` parameter
- **Expected**: The IP in the payload should reflect the actual client IP.
- **Actual**: Any caller can supply any IP (including `127.0.0.1`, `169.254.169.254`, or a victim's IP). The ingestor currently trusts this value for geolocation and threat enrichment.
- **Remediation**: The validation layer is correct in the SDK (invalid IPs are dropped). The ingestor should apply its own IP validation/normalisation and clearly document that the `ip` field is caller-supplied and not authoritative.

---

### [GRAY-002] Exception Message from Guzzle May Include Response Body in PHP Error Log
- **Severity**: 🟢 LOW
- **OWASP**: A09:2025 (Security Logging and Alerting Failures)
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **NIST CSF**: DE.CM (Continuous Monitoring)
- **Tested As**: SDK consumer with PHP error log access
- **Endpoint**: `send()` method — `error_log('[SOCWarden] Failed to send event: ' . $e->getMessage())`
- **Expected**: Errors are logged without response body content.
- **Actual**: `GuzzleHttp\Exception\RequestException::getMessage()` includes a truncated response body summary (via `BodySummarizer`) when the exception is created from a response. If the ingestor's error responses include internal details (table names, stack traces), those leak into the PHP error log. The API key itself is NOT in `getMessage()` (it's in the request header, not the URL), so this is limited to response body content.
- **Remediation**: Log only the HTTP status code, not the full exception message:
  ```php
  } catch (\Throwable $e) {
      $code = $e->getCode() ?: 'network';
      error_log('[SOCWarden] Failed to send event (HTTP ' . $code . ')');
  }
  ```

---

## 📍 Security Hotspots

### [HOTSPOT-001] `sanitizeQueryString()` — Sensitive Parameter Denylist
- **OWASP**: A04:2025 (Cryptographic Failures) / A09:2025
- **CWE**: CWE-532 (Insertion of Sensitive Information into Log File)
- **NIST CSF**: PR.DS
- **Compliance**: ASVS V7.1 | CC6.1
- **Location**: `src/SOCWarden.php:287-311`
- **Why sensitive**: The denylist approach (`['token', 'key', 'password', 'secret', ...]`) will miss any novel parameter names that carry sensitive values (e.g., `bearer_token`, `pin`, `otp`, `ssn`).
- **Risk if modified**: Adding new params without adding their canonical names to the denylist sends them to the ingestor in plaintext in the query string context field.
- **Review guidance**: Consider switching to an allowlist of known-safe parameters in future, or defaulting to redacting all parameters and explicitly allowing-through known-safe ones.

---

### [HOTSPOT-002] `dispatch()` — Silent Exception Swallowing
- **OWASP**: A10:2025 (Mishandling of Exceptional Conditions)
- **CWE**: CWE-390 (Detection of Error Condition Without Action) / CWE-755 (Improper Handling of Exceptional Conditions)
- **NIST CSF**: DE.AE
- **Compliance**: ASVS V7.4 | CC7.1
- **Location**: `src/SOCWarden.php:205-209`
- **Why sensitive**: `dispatch()` catches all `\Throwable` and only logs a message. This is intentional (SDK must not crash the host application), but any future change to the catch block that accidentally swallows important exceptions without even logging could silently suppress all security telemetry.
- **Risk if modified**: Widening the catch or removing the error_log call makes failures invisible. Narrowing it (e.g., only catching `RequestException`) may re-surface GuzzleHttp errors to the caller.
- **Review guidance**: Any PR touching `dispatch()` or `send()` must explicitly verify that all failure paths log to PHP error_log before returning.

---

### [HOTSPOT-003] `backoffUntil` In-Memory State — Multiple Workers Not Coordinated
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-362 (Race Condition)
- **NIST CSF**: DE.CM
- **Location**: `src/SOCWarden.php:28-29, 319-354`
- **Why sensitive**: Backoff state is per-process. Under PHP-FPM with many workers, every worker independently re-sends after 429, potentially causing a thundering herd against the ingestor quota endpoint.
- **Risk if modified**: Any change that moves backoff state to shared storage (Redis, APCu) must use atomic compare-and-set to prevent race conditions.
- **Review guidance**: Document the "each FPM worker independently respects backoff" behaviour so future maintainers understand it is by design.

---

### [HOTSPOT-004] `collectContext()` — Server PID in Telemetry
- **OWASP**: A09:2025 (Security Logging and Alerting Failures)
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **NIST CSF**: PR.DS
- **Location**: `src/SOCWarden.php:252`
- **Why sensitive**: `'pid' => getmypid()` sends the server process ID to the ingestor. In theory, a compromised ingestor or an attacker reading SDK telemetry could correlate PIDs across requests, map process usage patterns, or use them to craft targeted kill signals in some OS configurations.
- **Risk if modified**: Expanding `collectContext()` with additional server identifiers (e.g., `/proc/self/cgroup` for container metadata) could increase server fingerprinting surface.
- **Review guidance**: Consider whether PID is necessary in the telemetry schema. If the ingestor doesn't use it for enrichment, it can be safely removed.

---

## 🧹 Code Smells

### [SMELL-001] Test `setUp`/`tearDown` Cleaned Up Non-Existent Temp Files
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-1104
- **NIST CSF**: GV.RM
- **Location**: `tests/SOCWardenTest.php:17-32` (original)
- **Pattern**: `setUp()` and `tearDown()` ran `glob(sys_get_temp_dir() . '/socwarden_*')` and `@unlink()`-ed matches. The old file-based backoff was replaced with in-memory state (per comments in the source), but the test cleanup was never removed. This dead code implies the old implementation is still present (it is not), causing confusion and adding noise to the test suite.
- **Security implication**: Dead code referencing a replaced, previously-vulnerable subsystem (md5-based temp file backoff) implies the security fix might be incomplete to future reviewers.
- **Fix applied**: Removed `setUp()`/`tearDown()` methods. Replaced with a comment explaining the backoff is in-memory.

---

### [SMELL-002] `actorEmail` and `ip` Validation Inconsistency in `EventBuilder`
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-20 (Improper Input Validation)
- **NIST CSF**: PR.DS
- **Location**: `src/EventBuilder.php:60-67`
- **Pattern**: `EventBuilder::ip()` sets the IP without validation (validation only happens in `SOCWarden::resolveNamedArgs()`), similarly for `actorEmail()`. A developer using `EventBuilder` might assume these fields are validated at set-time.
- **Security implication**: Invalid IPs set via `EventBuilder` are silently dropped when `trackData()` calls `dispatch()`, which skips `resolveNamedArgs()` entirely — so the IP validation in `resolveNamedArgs()` does NOT apply to the builder path. The same applies to email.
- **Suggestion**: Add validation directly in `EventBuilder::ip()` and `EventBuilder::actorEmail()`:
  ```php
  public function ip(string $ip): static
  {
      if (filter_var($ip, FILTER_VALIDATE_IP) !== false) {
          $this->data['ip'] = $ip;
      }
      return $this;
  }

  public function actorEmail(string $email): static
  {
      if (filter_var($email, FILTER_VALIDATE_EMAIL) !== false) {
          $this->data['actor_email'] = $email;
      }
      return $this;
  }
  ```

---

## Positive Security Findings (Clean Areas)

The following areas were specifically examined and found to be well-implemented:

- **No `unserialize()`**: No PHP object injection vector exists anywhere in the SDK.
- **No command execution**: No `exec()`, `shell_exec()`, `system()`, `passthru()`, or backtick usage.
- **TLS verification enabled**: Guzzle defaults to `verify: true` (CA bundle verification). No override found.
- **No hardcoded secrets**: No API keys, passwords, or tokens in source code.
- **API key not in URLs**: Bearer token is in headers only, so it does not appear in server access logs.
- **Authorization header capture blocked**: The middleware's `collectContext()` explicitly does NOT capture `Authorization`, `Cookie`, or other sensitive request headers. Only safe contextual headers are forwarded.
- **Header spoofing removed**: A prior vulnerability (`X-SOCWarden-Context` header merging) was already fixed — the comment at `src/SOCWarden.php:268-270` confirms this.
- **Event type validation**: Regex-validated against `^[a-z][a-z0-9]{0,29}(\.[a-z][a-z0-9_]{0,29}){1,3}$` before dispatch.
- **IP validation**: `FILTER_VALIDATE_IP` enforced on caller-supplied IPs.
- **Query string redaction**: Sensitive parameter names (token, key, password, secret, code, auth, session, csrf) are redacted before inclusion in telemetry.
- **Dependency audit**: `composer audit` returned zero vulnerabilities on all production dependencies (guzzlehttp/guzzle 7.10.0, guzzlehttp/psr7 2.9.0, guzzlehttp/promises 2.3.0).
- **No git-tracked secrets**: Git log search for password/secret strings found nothing of concern in tracked files.

---

## Recommendations Summary

**Immediate (human attention required):**

1. **[INFO-002 — Supply Chain]** Add `composer audit` to the CI workflow as a mandatory step. Even though no CVEs exist today, new advisories appear continuously and this prevents regression.
2. **[SMELL-002 — Validation Gap]** Add IP and email validation directly in `EventBuilder::ip()` and `EventBuilder::actorEmail()`. Currently, events built via the fluent API bypass the validation in `resolveNamedArgs()`.
3. **[GRAY-002 — Log Hygiene]** Change the `dispatch()` catch block to log only the HTTP status code, not the full `$e->getMessage()` which can include the response body.

**Already fixed in this audit:**
- `connect_timeout` added to Guzzle client configuration (MEDIUM-001)
- `Retry-After` clamped to `BACKOFF_DURATION` maximum (MEDIUM-002)
- Endpoint scheme validation enforced to HTTP/HTTPS only (MEDIUM-003)
- `__debugInfo()` added to mask API key from var_dump output (LOW-001)
- `actorEmail` validated with `FILTER_VALIDATE_EMAIL` (LOW-002)
- Timestamp string validated via `DateTimeImmutable::createFromFormat` (LOW-003)
- CI actions pinned to commit SHA digests (INFO-001)
- Dead test setUp/tearDown code removed (SMELL-001)

---

## Methodology

| Aspect | Details |
|--------|---------|
| Phases executed | 1–5 (full mode) |
| Frameworks detected | PHP 8.2+ (raw, no framework), GuzzleHttp/Guzzle 7, PSR-7, PSR-15 |
| White-box categories | All 20 OWASP Top 10:2025 attack categories checked |
| Gray-box testing | No routes/sessions/roles in SDK; 2 architectural observations noted |
| Security hotspots | 4 flagged: query sanitization denylist, silent exception swallow, backoff state, PID in telemetry |
| Code smells | 2 flagged: dead test cleanup code, EventBuilder validation gap |
| Packs loaded | none |
| Scope exclusions | none (.security-audit-ignore not present) |
| Baseline comparison | none (.security-audit-baseline.json not present) |
| OWASP Top 10:2025 | 10/10 categories covered |
| NIST CSF 2.0 | GV, ID, PR, DE functions covered |
| CWE | 10 unique CWE IDs identified |
| SANS/CWE Top 25 | 3/25 matched (CWE-20, CWE-918, CWE-400) |
| ASVS 5.0 | 4/14 chapters with findings (V5, V9, V12, V14) |
| Additional frameworks | PCI DSS 4.0.1, MITRE ATT&CK, SOC 2, ISO 27001:2022 |

---

*Report generated by Claude Security Audit*
