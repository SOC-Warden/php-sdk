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
| 🟠 High | 1 (FIXED) |
| 🟡 Medium | 4 (all FIXED) |
| 🟢 Low | 4 (all FIXED) |
| 🔵 Informational | 2 |
| 🔲 Gray-box findings | 2 |
| 📍 Security hotspots | 4 |
| 🧹 Code smells | 2 |
| **Total findings** | **19** |

**Overall Risk Assessment**: The PHP SDK had one previously-unfixed HIGH vulnerability (SSRF via private/reserved IP endpoints) and one unaddressed validation inconsistency (EventBuilder bypassed field-level validation present in `track()`). Both are now fully remediated. All four medium findings and all four low findings are fixed. The SDK has a strong security baseline — no critical vulnerabilities exist. 62 tests pass, 0 deprecation warnings.

---

## OWASP Top 10:2025 Coverage

| OWASP ID | Category | Findings | Status |
|----------|----------|----------|--------|
| A01:2025 | Broken Access Control | 2 | ✅ Fixed |
| A02:2025 | Security Misconfiguration | 1 | ✅ Acceptable |
| A03:2025 | Software Supply Chain Failures | 2 | 🔴 Needs Attention |
| A04:2025 | Cryptographic Failures | 1 | ✅ Fixed |
| A05:2025 | Injection | 1 | ✅ Fixed |
| A06:2025 | Insecure Design | 3 | ✅ Fixed |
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
| PR (Protect) | PR.AA, PR.DS, PR.PS, PR.IR | 8 | ✅ Fixed |
| DE (Detect) | DE.CM, DE.AE | 1 | ✅ Acceptable |
| RS (Respond) | — | 0 | ✅ Clean |
| RC (Recover) | — | 0 | ✅ Clean |

---

## Compliance Coverage

| Framework | Coverage | Details |
|-----------|----------|---------|
| CWE | 12 unique CWEs identified | CWE-20, CWE-116, CWE-200, CWE-297, CWE-319, CWE-400, CWE-601, CWE-754, CWE-829, CWE-918, CWE-1035, CWE-1104 |
| SANS/CWE Top 25 | 4/25 entries found | CWE-20 (#12), CWE-918 (#19), CWE-400 (#24), CWE-116 (#25) |
| OWASP ASVS 5.0 | 5/14 chapters with findings | V5 (Validation), V7 (Error Handling), V9 (Communication), V12 (SSRF), V14 (Configuration) |
| PCI DSS 4.0.1 | 3 requirements relevant | 6.2.4 (Injection), 6.3.2 (Inventory of third-party software), 6.5.1 (Insecure development) |
| MITRE ATT&CK | 3 techniques mapped | T1190 (Exploit Public-Facing Application), T1498 (Network DoS), T1083 (File & Directory Discovery via SSRF) |
| SOC 2 | 3 criteria with findings | CC6.1, CC6.6, CC7.1 |
| ISO 27001:2022 | 4 controls with findings | A.8.9, A.8.20, A.8.22, A.8.28 |

---

## 🟠 High Findings

### 🟠 [HIGH-001] SSRF via Private/Reserved IP Endpoint — FIXED
- **Severity**: 🟠 HIGH
- **OWASP**: A01:2025 (Broken Access Control — SSRF)
- **CWE**: CWE-918 (Server-Side Request Forgery)
- **NIST CSF**: PR.AA (Access Control) / PR.DS (Data Security)
- **Compliance**: SANS Top 25 #19 | ASVS V12.6.1 | PCI DSS 6.2.4 | T1083 | CC6.6 | A.8.22
- **Location**: `src/SOCWarden.php:46-53` (constructor URL validation) — **FIXED**
- **Attack Vector**:
  The prior endpoint validation only rejected non-HTTP/HTTPS schemes and malformed URLs. It did not block private, loopback, or link-local addresses. An attacker who controls the SDK's `$endpoint` configuration value (e.g., via a compromised `.env` file, a misconfigured environment variable, or a supply-chain compromise) could set it to:
  - `http://127.0.0.1:6379` — probe Redis
  - `http://169.254.169.254/latest/meta-data/` — AWS EC2 Instance Metadata Service credential theft
  - `http://10.0.0.1/internal-api` — reach internal services
  - `http://192.168.1.1/` — scan internal network infrastructure

  The SDK would then make an authenticated HTTP POST to that internal address on every `track()` call, effectively acting as an unauthenticated internal HTTP probe. Since the POST body carries a JSON payload the attacker partially controls (event type, metadata), this can also be used to deliver arbitrary JSON to internal HTTP endpoints that process request bodies without authentication.

- **Impact**: Cloud credential theft (IMDS), internal network reconnaissance, potential code execution on internal services that trust loopback/LAN connections. On shared hosting environments, the SDK can probe co-tenant infrastructure.
- **Vulnerable Code**:
  ```php
  // Before fix — only scheme was validated, not the resolved IP
  $scheme = strtolower((string) parse_url($normalised, PHP_URL_SCHEME));
  if (! in_array($scheme, ['http', 'https'], true) || filter_var($normalised, FILTER_VALIDATE_URL) === false) {
      throw new \InvalidArgumentException('...');
  }
  // http://127.0.0.1, http://169.254.169.254, http://10.x.x.x all passed
  ```
- **Remediation**: Added `assertEndpointIsNotPrivate()` which resolves the hostname at construction time and rejects any address that fails `FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE`. A `SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=1` escape-hatch env var is provided for isolated test environments where the ingestor genuinely runs on a private address.
  ```php
  private function assertEndpointIsNotPrivate(string $normalised): void
  {
      if (getenv('SOCWARDEN_ALLOW_PRIVATE_ENDPOINT') === '1') {
          return;
      }

      $host     = trim((string) parse_url($normalised, PHP_URL_HOST), '[]');
      $resolved = gethostbyname($host);

      if ($resolved === $host && filter_var($host, FILTER_VALIDATE_IP) === false) {
          return; // unresolvable hostname — let the connection fail naturally
      }

      if (filter_var($resolved, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
          throw new \InvalidArgumentException(sprintf(
              '[SOCWarden] Endpoint resolves to a private or reserved IP address (%s → %s). '
              . 'Set SOCWARDEN_ALLOW_PRIVATE_ENDPOINT=1 to override in test environments.',
              $host, $resolved,
          ));
      }
  }
  ```
  New tests: `test_endpoint_rejects_private_and_reserved_ips` (7 data sets covering loopback IPv4, localhost, 169.254.169.254, RFC-1918 10/8, 172.16/12, 192.168/16, 0.0.0.0) + `test_endpoint_allows_private_ip_when_env_var_set`.

---

## 🟡 Medium Findings

### 🟡 [MEDIUM-001] EventBuilder Bypasses Field Validation Present in `track()` — FIXED
- **Severity**: 🟡 MEDIUM
- **OWASP**: A05:2025 (Injection) / A06:2025 (Insecure Design)
- **CWE**: CWE-20 (Improper Input Validation) / CWE-116 (Improper Encoding or Escaping of Output)
- **NIST CSF**: PR.DS (Data Security)
- **Compliance**: SANS Top 25 #25 | ASVS V5.1.3 | PCI DSS 6.2.4 | CC6.1 | A.8.28
- **Location**: `src/EventBuilder.php:29-116` — **FIXED**
- **Attack Vector**:
  The `SOCWarden::track()` path validates three fields before including them in the JSON payload: `actor_email` (via `FILTER_VALIDATE_EMAIL`), `ip` (via `FILTER_VALIDATE_IP`), and `timestamp` strings (via `DateTimeImmutable::createFromFormat`). The `EventBuilder` fluent API — the recommended usage path per the README — set all three fields with no validation at all. A caller using `EventBuilder` could send:
  - Arbitrary strings as `actor_email` to the ingestor (e.g., `"not@email<script>"`) — may cause ingestor parsing failures or downstream XSS if the email value is rendered.
  - Arbitrary strings as `ip` — the enricher performs GeoIP lookups on this field; a non-IP string causes lookup errors.
  - Arbitrary strings as `timestamp` — the ingestor expects ISO 8601; a garbage value causes the event to be rejected or mis-ordered in the event timeline.
  This is a validation bypass by API surface: the secure codepath (`track()`) and the insecure codepath (`EventBuilder`) produced different security guarantees for identical intent.
- **Vulnerable Code**:
  ```php
  // EventBuilder::actorEmail() — no validation
  public function actorEmail(string $email): static
  {
      $this->data['actor_email'] = $email; // raw assignment, no filter_var
      return $this;
  }

  // EventBuilder::ip() — no validation
  public function ip(string $ip): static
  {
      $this->data['ip'] = $ip; // raw assignment, no FILTER_VALIDATE_IP
      return $this;
  }

  // EventBuilder::timestamp() — no validation for string path
  public function timestamp(\DateTimeInterface|string $timestamp): static
  {
      $this->data['timestamp'] = $timestamp instanceof \DateTimeInterface
          ? $timestamp->format('c')
          : $timestamp; // raw string, no ISO 8601 parse check
      return $this;
  }
  ```
- **Remediation**: Added `filter_var` guards matching `track()` to `actorEmail()`, `actor()` (when email is provided), `ip()`, and `timestamp()` in `EventBuilder`. Invalid values are silently dropped with an `error_log` notice. New tests: 7 tests covering both valid and invalid inputs for each field via `EventBuilder`.

### 🟡 [MEDIUM-002] Missing TCP Connect Timeout Allows Indefinite Blocking — FIXED
- **Severity**: 🟡 MEDIUM
- **OWASP**: A10:2025 (Mishandling of Exceptional Conditions)
- **CWE**: CWE-400 (Uncontrolled Resource Consumption) / CWE-754 (Improper Check for Unusual Conditions)
- **NIST CSF**: DE.AE / PR.IR
- **Compliance**: SANS Top 25 #24 | ASVS V9.1 | PCI DSS 6.2.4 | CC7.1 | A.8.20
- **Location**: `src/SOCWarden.php` (Guzzle client construction) — **FIXED**
- **Attack Vector**: The Guzzle client was initialised with only `timeout` (total transfer timeout). TCP handshake + DNS resolution could consume the full timeout budget. If `timeout=0` (unlimited), the calling process blocks forever.
- **Remediation**: Added `'connect_timeout' => min($this->timeout, 3)` to the Guzzle client options.

### 🟡 [MEDIUM-003] Unclamped `Retry-After` Response Header Enables Backoff DoS — FIXED
- **Severity**: 🟡 MEDIUM
- **OWASP**: A10:2025 / A06:2025
- **CWE**: CWE-400 / CWE-20
- **NIST CSF**: DE.AE
- **Compliance**: SANS Top 25 #24 | ASVS V11.1 | T1498 | CC6.1 | A.8.9
- **Location**: `src/SOCWarden.php` (429 handling) — **FIXED**
- **Attack Vector**: A compromised ingestor or MitM could return `Retry-After: 999999999`, permanently silencing the SDK for the process lifetime.
- **Remediation**: Added `min(..., self::BACKOFF_DURATION)` clamp on the `Retry-After` value.

### 🟡 [MEDIUM-004] Endpoint URL Not Validated for Scheme or Syntax — FIXED
- **Severity**: 🟡 MEDIUM
- **OWASP**: A01:2025 / A06:2025
- **CWE**: CWE-918 / CWE-20
- **NIST CSF**: PR.DS / PR.AA
- **Compliance**: SANS Top 25 #19 | ASVS V12.6 | T1190 | CC6.1 | A.8.28
- **Location**: `src/SOCWarden.php:46-53` — **FIXED**
- **Attack Vector**: The constructor originally accepted any string as `$endpoint`. Non-HTTP schemes were accepted by Guzzle and only fail at send time with an opaque error.
- **Remediation**: Added `filter_var(FILTER_VALIDATE_URL)` + scheme allowlist `['http', 'https']` at construction time, throwing `InvalidArgumentException` immediately on bad input.

---

## 🟢 Low & 🔵 Informational Findings

### 🟢 [LOW-001] API Key Exposed in `var_dump` / `print_r` Output — FIXED
- **Severity**: 🟢 LOW
- **OWASP**: A04:2025 (Cryptographic Failures)
- **CWE**: CWE-200 (Exposure of Sensitive Information)
- **NIST CSF**: PR.DS
- **Compliance**: ASVS V8.3.6 | CC6.1 | A.8.20
- **Location**: `src/SOCWarden.php` — **FIXED**
- **Remediation**: `__debugInfo()` implemented — returns `'apiKey' => '***REDACTED***'` so the key never appears in `var_dump` or crash dumps.

### 🟢 [LOW-002] `actorEmail` Not Validated in `track()` Path — FIXED
- **Severity**: 🟢 LOW
- **OWASP**: A06:2025
- **CWE**: CWE-20
- **NIST CSF**: PR.DS
- **Location**: `src/SOCWarden.php:194` — **FIXED**
- **Remediation**: `filter_var($actorEmail, FILTER_VALIDATE_EMAIL)` guard added; invalid emails are dropped with `error_log`.

### 🟢 [LOW-003] Timestamp String Not Validated in `track()` Path — FIXED
- **Severity**: 🟢 LOW
- **OWASP**: A06:2025
- **CWE**: CWE-20
- **NIST CSF**: PR.DS
- **Location**: `src/SOCWarden.php:213-220` — **FIXED**
- **Remediation**: `DateTimeImmutable::createFromFormat` with ATOM and UTC-Z patterns validates the string before sending.

### 🟢 [LOW-004] PHPUnit `@dataProvider` Doc-comment Deprecations — FIXED
- **Severity**: 🟢 LOW
- **OWASP**: A03:2025 (Software Supply Chain Failures)
- **CWE**: CWE-1035 (Use of Obsolete API)
- **NIST CSF**: GV.SC
- **Location**: `tests/ContractTest.php:86,108`, `tests/SOCWardenTest.php:138` — **FIXED**
- **Pattern**: PHPUnit 11 deprecates `@dataProvider` in doc-comments; PHPUnit 12 removes support. Three test methods used the doc-comment form.
- **Remediation**: Replaced all three `@dataProvider` doc-comments with `#[\PHPUnit\Framework\Attributes\DataProvider('...')]` PHP 8 attribute syntax. Test output is now clean: `62 tests, 128 assertions`, 0 deprecation warnings.

### 🔵 [INFO-001] HTTP Endpoint Allowed in Non-Production Environments
- **Severity**: 🔵 INFO
- **OWASP**: A04:2025
- **CWE**: CWE-319 (Cleartext Transmission of Sensitive Information)
- **NIST CSF**: PR.DS
- **Location**: `src/SOCWarden.php:56-64`
- **Pattern**: The SDK allows HTTP endpoints in non-production environments but emits `error_log` warnings. When `APP_ENV=production` or `SOCWARDEN_ENV=production`, HTTPS is enforced.
- **Assessment**: Acceptable for developer ergonomics. The production HTTPS enforcement is correct. No action required.

### 🔵 [INFO-002] No Dependency Vulnerabilities Found
- **Severity**: 🔵 INFO
- **OWASP**: A03:2025
- **CWE**: CWE-1104 (Use of Unmaintained Third-Party Components)
- **NIST CSF**: GV.SC
- **Location**: `composer.lock`
- **Pattern**: `composer audit` found no security advisories. All locked dependencies (guzzlehttp/guzzle 7.10.0, guzzlehttp/psr7 2.9.0, guzzlehttp/promises 2.3.0) are current stable releases.
- **Assessment**: Clean. Add `composer audit` to CI on every dependency update.

---

## 🔲 Gray-Box Findings

### [GRAY-001] No Client-Side Rate Limiting on Event Emission
- **Severity**: 🟡 MEDIUM
- **OWASP**: A06:2025 (Insecure Design)
- **CWE**: CWE-400 (Uncontrolled Resource Consumption)
- **NIST CSF**: DE.CM / PR.DS
- **Compliance**: ASVS V11.1 | CC7.1
- **Tested As**: SDK consumer (no authentication context)
- **Endpoint**: `POST /v1/events` (ingestor)
- **Expected**: SDK should self-throttle to prevent runaway event storms that exhaust ingestor quota or cause cost overruns.
- **Actual**: The SDK has no client-side rate limiting. A tight loop calling `track()` will attempt one HTTP request per iteration until the ingestor returns a 429. High-throughput applications with misconfigured loops or exception handlers can generate thousands of events per second.
- **Remediation**: Consider adding an optional `maxEventsPerSecond` constructor parameter with a token-bucket implementation, or document the expected call rate and add a warning if calls exceed a threshold. The existing 429 backoff provides protection after the fact but not prevention.

### [GRAY-002] `trackData()` Accepts Arbitrary Field Names With No Developer Feedback
- **Severity**: 🟢 LOW
- **OWASP**: A06:2025
- **CWE**: CWE-20
- **NIST CSF**: PR.DS
- **Compliance**: ASVS V5.1 | CC6.1
- **Tested As**: SDK consumer
- **Endpoint**: Internal — `buildPayload()` allowlist in `src/SOCWarden.php:269`
- **Expected**: Only schema-valid fields should reach the ingestor; typos should be surfaced to the developer.
- **Actual**: `trackData()` passes a raw array into `buildPayload()`, which only copies whitelisted fields. Unknown fields (e.g., `'actorId'` instead of `'actor_id'`) are silently dropped without any warning.
- **Remediation**: Log unknown/unexpected fields with `error_log` to aid debugging without breaking the API contract.

---

## 📍 Security Hotspots

### [HOTSPOT-001] `send()` — Backoff State Mutation
- **OWASP**: A10:2025
- **CWE**: CWE-754
- **NIST CSF**: DE.AE
- **Location**: `src/SOCWarden.php:399-453`
- **Why sensitive**: `$backoffUntil` and `$lastProbe` are mutable instance state. In long-running workers or Octane applications, backoff state accumulates across requests.
- **Risk if modified**: Changing probe interval, backoff duration, or time comparison logic without updating tests could re-introduce the silent-suppression bug.
- **Review guidance**: Any change to `send()` must update `test_429_sets_backoff_and_sends_probe_on_next_call` and `test_retry_after_is_clamped_to_max_backoff`.

### [HOTSPOT-002] `assertEndpointIsNotPrivate()` — DNS-Based SSRF Guard
- **OWASP**: A01:2025
- **CWE**: CWE-918
- **NIST CSF**: PR.AA
- **Location**: `src/SOCWarden.php:181-225`
- **Why sensitive**: The SSRF guard resolves the hostname once at construction time. DNS rebinding can change resolution after construction — the guard is correct for misconfiguration prevention but does not prevent sophisticated DNS rebinding by a determined attacker.
- **Risk if modified**: Removing or weakening `FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE` re-opens the SSRF vector. The `SOCWARDEN_ALLOW_PRIVATE_ENDPOINT` escape-hatch must remain restricted to test/dev only.
- **Review guidance**: If the SDK ever adds redirect-following or proxy support, apply the same IP-range check to each resolved hop.

### [HOTSPOT-003] `sanitizeQueryString()` — Sensitive Parameter Redaction
- **OWASP**: A09:2025
- **CWE**: CWE-200
- **NIST CSF**: DE.CM
- **Location**: `src/SOCWarden.php:374-400`
- **Why sensitive**: The sensitive-parameter keyword list (`token`, `key`, `password`, `secret`, `code`, `auth`, `session`, `csrf`) uses substring match (`str_contains`). OAuth parameters like `nonce`, `id_token`, `access_token`, `refresh_token` are not yet covered.
- **Risk if modified**: Adding case sensitivity, switching to exact-match, or removing entries could leak OAuth codes or session IDs into event context.
- **Review guidance**: Extend the keyword list before adding OAuth/SSO support.

### [HOTSPOT-004] `collectContext()` — Server Metadata Disclosure
- **OWASP**: A02:2025
- **CWE**: CWE-200
- **NIST CSF**: PR.DS
- **Location**: `src/SOCWarden.php:327-357`
- **Why sensitive**: The context block sends `hostname`, PHP version string, and PID to the ingestor. In a multi-tenant SaaS environment, hostname can reveal internal server naming conventions.
- **Risk if modified**: Adding `$_SERVER` contents without filtering could inadvertently capture sensitive environment variables.
- **Review guidance**: Any addition to `collectContext()` must be reviewed against the principle of minimum necessary disclosure.

---

## 🧹 Code Smells

### [SMELL-001] `trackData()` Validation Gap — Raw Array Bypasses Field Guards
- **OWASP**: A06:2025
- **CWE**: CWE-20
- **NIST CSF**: GV.RM
- **Location**: `src/SOCWarden.php:145-148`
- **Pattern**: `trackData()` accepts a raw `array $data` with no validation. `track()` validates fields via `resolveNamedArgs()` which `trackData()` bypasses entirely. A raw `['actor_email' => 'bad-input']` passes through `buildPayload()` unchanged.
- **Security implication**: Developers calling `trackData()` with unvalidated user input can bypass the email/IP/timestamp validation that `track()` enforces.
- **Suggestion**: Either apply field-level validators inside `buildPayload()` (all call paths) or clearly document that callers of `trackData()` must pre-validate values. Consider adding a note to the `trackData()` PHPDoc.

### [SMELL-002] PHPUnit `@dataProvider` Doc-comment Annotations — FIXED
- **OWASP**: A03:2025
- **CWE**: CWE-1035
- **NIST CSF**: GV.SC
- **Location**: `tests/ContractTest.php:86,108`, `tests/SOCWardenTest.php:138`
- **Pattern**: Three test methods used the deprecated `@dataProvider` doc-comment form.
- **Security implication**: Accumulating deprecation warnings masks new genuine issues; upgrading to PHPUnit 12 would silently break data-driven tests.
- **Fix applied**: Replaced with `#[\PHPUnit\Framework\Attributes\DataProvider('...')]` PHP 8 attribute syntax.

---

## Recommendations Summary

### Completed (Fixed in This Audit)
1. **HIGH-001** SSRF via private IPs — `assertEndpointIsNotPrivate()` added with 8 new tests.
2. **MEDIUM-001** EventBuilder validation parity — `actorEmail()`, `actor()` (email param), `ip()`, `timestamp()` now validate identically to `track()`, with 7 new tests.
3. **MEDIUM-002** Connect timeout — `connect_timeout` added.
4. **MEDIUM-003** Retry-After clamp — `min(..., BACKOFF_DURATION)` applied.
5. **MEDIUM-004** Endpoint URL validation — scheme allowlist + `FILTER_VALIDATE_URL`.
6. **LOW-001 through LOW-004** — `__debugInfo()`, email/timestamp/IP validation, PHPUnit attribute syntax.

### Needs Human Attention
1. **GRAY-001** Add optional client-side rate limiting (`maxEventsPerSecond`) to prevent event storms before the ingestor throttles.
2. **SMELL-001** Apply `buildPayload()` field-level validators on all call paths (including `trackData()`), or document the pre-validation requirement explicitly.
3. **HOTSPOT-003** Add `nonce`, `id_token`, `access_token`, `refresh_token` to the sensitive query param list before adding OAuth/SSO support.
4. **A03:2025** Add `composer audit` to CI to catch new CVEs automatically.

---

## Methodology

| Aspect | Details |
|--------|---------|
| Phases executed | 1-5 (full audit) |
| Frameworks detected | PHP 8.4 (runtime), Guzzle 7.x (HTTP client), PSR-7/PSR-15 (interfaces) |
| White-box categories | All 20 OWASP-mapped categories |
| Gray-box testing | SDK consumer role; endpoint probing; field-level bypass analysis |
| Security hotspots | 4 (backoff state, SSRF guard, query sanitization, context collection) |
| Code smells | 2 (trackData validation gap, PHPUnit deprecations — latter fixed) |
| Packs loaded | none |
| Scope exclusions | vendor/ excluded from analysis |
| Baseline comparison | no |
| OWASP Top 10:2025 | 10/10 categories covered |
| NIST CSF 2.0 | GV, ID, PR, DE functions covered |
| CWE | 12 unique CWE IDs identified |
| SANS/CWE Top 25 | 4/25 matched |
| ASVS 5.0 | V5, V7, V9, V11, V12, V14 chapters checked |
| Additional frameworks | PCI DSS 4.0.1, MITRE ATT&CK, SOC 2, ISO 27001:2022 |

---

*Report generated by Claude Security Audit*
