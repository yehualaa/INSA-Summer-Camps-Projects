# 🛡️ Vulnerability Assessment Report: Vuln-Bank

**Program:** Information Network Security Administration (INSA) — CTC CS Advanced (Assignment 01)  
**Author:** Yehualeshet Temesgen  
**Target Application:** Vuln-Bank (`http://localhost:5000` / `https://vulnbank.org`)  
**Tools Used:** Burp Suite (Proxy, Intruder, Repeater), SQLMap, `jwt_tool.py`

![Vuln-Bank Home Page](images/00_cover_vulnbank.png)

---

## 📋 Executive Summary

This report documents **15 critical, high, and medium-severity vulnerabilities** identified during a security assessment of **Vuln-Bank**, an intentionally vulnerable banking web application. The assessment uncovered severe weaknesses across authentication, session management, authorization (IDOR/BOPLA), file upload handling, and financial business logic.

| # | Vulnerability Name | Affected Endpoint / Feature | Severity |
| :- | :--- | :--- | :--- |
| 1 | [SQL Injection (Authentication Bypass)](#1-sql-injection-authentication-bypass) | `/login` | Critical |
| 2 | [Weak Password Reset (PIN Brute Force)](#2-weak-password-reset-pin-brute-force) | `/api/v2/reset-password` | High |
| 3 | [Username Enumeration](#3-username-enumeration) | `/api/v2/forgot-password` | Medium |
| 4 | [JWT Secret Key Brute Force](#4-jwt-secret-key-brute-force) | Authentication Tokens | Critical |
| 5 | [JWT Token Tampering (Privilege Escalation)](#5-jwt-token-tampering-privilege-escalation) | `/sup3r_scr3t_admin` | Critical |
| 6 | [Persistent JWT in Cookies After Logout](#6-persistent-jwt-in-cookies-after-logout) | Logout / Session Handling | Medium |
| 7 | [Improper Validation (Negative Balance Transfer)](#7-improper-validation-negative-balance-transfer) | Money Transfer | High |
| 8 | [Mass Assignment in Card Limit Updates](#8-mass-assignment-in-card-limit-updates) | `/update-card` | High |
| 9 | [Unrestricted File Upload (RCE)](#9-unrestricted-file-upload-rce) | Change Profile Picture | Critical |
| 10 | [Insecure Direct Object Reference (IDOR)](#10-insecure-direct-object-reference-idor) | `/api/v1/card/update-limit` | High |
| 11 | [Mass Assignment & Privilege Escalation](#11-mass-assignment--privilege-escalation) | `/api/v1/auth/register` | Critical |
| 12 | [Oversized File Upload (DoS)](#12-oversized-file-upload-dos) | Change Profile Picture | Medium |
| 13 | [Sensitive Information Disclosure](#13-sensitive-information-disclosure) | `/api/virtual-cards` | High |
| 14 | [Balance Manipulation via Mass Assignment](#14-balance-manipulation-via-mass-assignment) | `/api/v1/auth/register` | Critical |
| 15 | [Lack of Rate Limiting on Money Transfer](#15-lack-of-rate-limiting-on-money-transfer) | `/transfer` | High |

---

## 🔍 Detailed Findings & Proof of Concept

### 1. SQL Injection (Authentication Bypass)
* **CVSS v3.1:** `9.1` (Critical)
* **Description:** The `username` field on the login endpoint (`/login`) is vulnerable to SQL injection, allowing authentication bypass and direct access to the administrator dashboard (`admin`).
* **Proof of Concept (PoC):**
  * **Payload:** `Yohanan ' OR '1'='1'--` with password `123`
  * **SQLMap Enumeration:**
    ```bash
    sqlmap -u "https://vulnbank.org" --data="username=Yohanan&password=123" --dbs
    ```
  * ![SQL Injection PoC in Burp Suite](images/01_sqli_burp.png)
* **Impact:** Unauthorized administrative access, full database enumeration (`vulnbank_db`), and data theft or manipulation.
* **Remediation:** Use parameterized queries (prepared statements) or ORM frameworks, validate and sanitize all inputs, enforce least-privilege database permissions, and suppress verbose error messages.

---

### 2. Weak Password Reset (PIN Brute Force)
* **Description:** The `/api/v2/reset-password` endpoint lacks rate limiting and account lockout controls while relying on a predictable 3-digit reset PIN (`000`–`999`).
* **Proof of Concept (PoC):** Intercepted the reset request in Burp Suite Intruder and launched a Sniper attack across all 1,000 possible 3-digit PIN combinations until a valid response was returned.
  * ![Brute Force PIN Attack via Burp Intruder](images/02_reset_pin_intruder.png)
* **Impact:** Unauthorized password resets and full account takeover without user consent.
* **Remediation:** Enforce strict rate limiting and temporary account lockouts after failed attempts, use longer alphanumeric reset tokens, and require Multi-Factor Authentication (MFA).

---

### 3. Username Enumeration
* **Description:** The `/api/v2/forgot-password` endpoint reveals whether an account exists through distinct HTTP status codes and response messages (`200 OK` with `"Reset PIN has been sent your email."` vs. `404 Not Found` with `"User not found"`).
* **Proof of Concept (PoC):** Fuzzed the `username` JSON parameter using Burp Suite Intruder to enumerate valid accounts, successfully identifying the `admin` account.
  * ![Username Enumeration via Forgot Password API](images/03_username_enum.png)
* **Impact:** Allows attackers to compile a verified list of usernames for targeted brute-force or phishing campaigns.
* **Remediation:** Return a uniform, generic response message and HTTP status code regardless of whether the submitted username exists, and monitor repeated reset requests.

---

### 4. JWT Secret Key Brute Force
* **Description:** The application signs JSON Web Tokens (JWTs) using `HS256` with a weak, easily guessable signing secret.
* **Proof of Concept (PoC):** Cracked the JWT signing key offline using `jwt_tool.py` in dictionary attack mode (`-C`), recovering the secret key `secret123`.
  * ![Cracking JWT Secret with jwt_tool](images/04_jwt_cracking.png)
* **Impact:** Attackers can forge valid authentication tokens for any user without knowing their credentials.
* **Remediation:** Use a cryptographically strong, randomly generated signing key (at least 256 bits for `HS256`) stored securely outside the application codebase.

---

### 5. JWT Token Tampering (Privilege Escalation)
* **Description:** After recovering the signing key, JWT payload claims can be modified to escalate privileges and re-signed without server-side validation.
* **Proof of Concept (PoC):** Decoded the token in `jwt_tool.py`, changed `"is_admin": false` to `"is_admin": true`, re-signed it using `secret123`, and sent a GET request to `/sup3r_scr3t_admin`.
  ```json
  {
    "user_id": 2,
    "username": "surafiel",
    "is_admin": true
  }
  ```
  * ![Admin Panel Access via Tampered JWT](images/05_jwt_admin_access.png)
* **Impact:** Complete privilege escalation and administrative control over the banking application.
* **Remediation:** Switch to asymmetric signing (`RS256`) and validate user roles and permissions directly against the server-side database rather than trusting client-side JWT claims.

---

### 6. Persistent JWT in Cookies After Logout
* **Description:** Logging out via the application UI neither invalidates the JWT on the server nor clears the `token` cookie from the user's browser.
* **Proof of Concept (PoC):** Logged out of `user1`, copied the lingering `token` cookie from browser storage, and replayed authenticated requests to protected endpoints—which succeeded.
  * ![Persistent JWT Cookie After Logout](images/06_persistent_jwt_logout.png)
* **Impact:** Session hijacking if a user accesses their account on a public or shared computer.
* **Remediation:** Clear cookies immediately upon logout and maintain a server-side token blocklist (or use short-lived access tokens with refresh token rotation).

---

### 7. Improper Validation (Negative Balance Transfer)
* **Description:** The money transfer endpoint fails to verify whether the sender has sufficient funds or whether the transfer amount is valid.
* **Proof of Concept (PoC):** Initiated a transfer exceeding `user2`'s available `$1,000` balance (including negative values such as `-$1,200`), leaving `user2` with a balance of `-$200` while crediting the target account.
  * ![Negative Balance Transfer Exploitation](images/07_negative_balance_transfer.png)
* **Impact:** Arbitrary money creation, financial fraud, and business logic corruption.
* **Remediation:** Enforce strict server-side checks confirming `transfer_amount > 0` and `sender_balance >= transfer_amount` before executing any database transaction.

---

### 8. Mass Assignment in Card Limit Updates
* **Description:** The `/update-card` endpoint binds incoming JSON parameters directly to internal card model properties without property-level authorization (`API3:2023 BOPLA`).
* **Proof of Concept (PoC):** Intercepted the card limit update request in Burp Suite and injected an unauthorized `"current_balance"` field:
  ```json
  {
    "card_limit": 1000000,
    "current_balance": 10530000
  }
  ```
  * ![Card Balance & Limit Manipulation](images/08_card_mass_assignment.png)
* **Impact:** Unauthorized modification of virtual card balances and credit limits.
* **Remediation:** Implement strict allowlist validation using Data Transfer Objects (DTOs) so only permitted fields can be updated by the user.

---

### 9. Unrestricted File Upload (RCE)
* **Description:** The "Change Profile Picture" feature lacks server-side validation for file extensions and content types.
* **Proof of Concept (PoC):** Uploaded a malicious PHP web shell (`phpshell.php`) through the profile picture uploader; the application accepted the file and returned `"Upload successful"`.
  * ![Unrestricted PHP Shell Upload](images/09_unrestricted_file_upload.png)
* **Impact:** Remote Code Execution (RCE) and full compromise of the underlying web server.
* **Remediation:** Enforce an extension allowlist (`.jpg`, `.png`), verify file magic numbers, rename files to random UUIDs, and store uploads in a non-executable directory.

---

### 10. Insecure Direct Object Reference (IDOR)
* **Description:** The `/api/v1/card/update-limit` endpoint fails to check whether the authenticated user owns the specified `card_id`.
* **Proof of Concept (PoC):** Intercepted the POST request in Burp Suite and modified `card_id` to another user's card identifier, successfully altering their card limit.
  * ![IDOR Card Limit Manipulation](images/10_idor_card_limit.png)
* **Impact:** Unauthorized manipulation of other customers' virtual card settings.
* **Remediation:** Verify object ownership against the authenticated user's session ID on every API request before processing updates.

---

### 11. Mass Assignment & Privilege Escalation
* **Description:** The `/api/v1/auth/register` endpoint accepts privileged internal fields in the registration JSON payload.
* **Proof of Concept (PoC):** Added `"is_admin": "true"` and `"balance": "2000000.0"` when registering `user2`, creating an administrator account with a `$2,000,000` balance.
  * ![Admin Registration via Mass Assignment](images/11_register_admin_mass_assignment.png)
* **Impact:** Instant administrative privilege escalation and unauthorized creation of funds.
* **Remediation:** Restrict registration input binding strictly to `username` and `password`, initializing roles and balances exclusively on the backend.

---

### 12. Oversized File Upload (DoS)
* **Description:** The profile picture upload feature enforces no maximum file size restrictions.
* **Proof of Concept (PoC):** Uploaded a `68.1 MB` file via the profile picture form, which the server accepted without rejection.
  * ![Oversized File Upload PoC](images/12_oversized_file_upload.png)
* **Impact:** Denial of Service (DoS) via disk space, memory, and network bandwidth exhaustion.
* **Remediation:** Enforce maximum request body sizes at both the web server level (Nginx/Apache) and application logic level (e.g., `5 MB` cap).

---

### 13. Sensitive Information Disclosure
* **Description:** The `/api/virtual-cards` endpoint returns full, unmasked card credentials and sequential database IDs in plaintext.
* **Proof of Concept (PoC):** Inspected the API response for a standard user request, exposing the full card number, CVV, expiration date, and internal sequential ID (`id: 4`).
  * ![Sensitive Card Data Exposure in API Response](images/13_sensitive_data_disclosure.png)
* **Impact:** Compromise of PCI-sensitive payment data and facilitation of IDOR/BOLA enumeration attacks.
* **Remediation:** Mask card numbers (return only the last 4 digits), never expose CVVs after card creation, and replace sequential IDs with random UUIDs.

---

### 14. Balance Manipulation via Mass Assignment
* **Description:** Similar to Finding #11, the user registration API blindly processes a user-supplied `balance` attribute.
* **Proof of Concept (PoC):** Injected `"balance": 10530000` into the registration request body, creating `user1` with an initial balance of `$10,530,000.0`.
  * ![Initial Balance Manipulation During Registration](images/14_register_balance_manipulation.png)
* **Impact:** Direct financial fraud and corruption of system accounting integrity.
* **Remediation:** Use strict DTOs during registration and hardcode initial account balances to `0.0` server-side.

---

### 15. Lack of Rate Limiting on Money Transfer
* **Description:** The `/transfer` endpoint lacks rate limiting and idempotency controls, allowing identical transfer requests to be replayed rapidly.
* **Proof of Concept (PoC):** Captured a legitimate money transfer request and replayed it multiple times in rapid succession, triggering duplicate fund transfers.
  * ![Transfer Replay Attack](images/15_transfer_rate_limit.png)
* **Impact:** Account drainage via duplicate debits and potential server resource exhaustion.
* **Remediation:** Implement server-side rate limiting, require unique single-use **idempotency keys** per transaction, and apply database transaction locking.

---

## 📁 Repository Setup Instructions
1. Create an `images/` folder in your GitHub repository alongside this `README.md`.
2. Extract the embedded images from your document (`word/media/image*.png` inside the `.docx` archive or via `pdfimages -png` on the PDF) and save them into `images/` using the filenames linked above (`00_cover_vulnbank.png` through `15_transfer_rate_limit.png`).
