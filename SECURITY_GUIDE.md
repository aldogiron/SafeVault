# SafeVault Input Validation & Security Guide

## Overview

This guide explains the input validation and sanitization strategies implemented in SafeVault to prevent common web vulnerabilities including XSS, SQL Injection, and other injection attacks.

---

## 1. Key Security Principles

### Defense in Depth
- **Client-side validation**: Immediate user feedback, prevents most honest mistakes
- **Server-side validation**: Required - never trust client-side validation alone
- **Input sanitization**: Remove or escape dangerous characters
- **Output encoding**: Encode data before displaying to prevent XSS
- **Parameterized queries**: Prevent SQL injection

### Never Trust User Input
All input from users should be treated as potentially malicious:
```
✗ Username: `<img src=x onerror=alert('XSS')>`
✓ After sanitization: `&lt;img src=x onerror=alert('XSS')&gt;`
```

---

## 2. Common Vulnerabilities & Prevention

### A. Cross-Site Scripting (XSS)

**Attack Vector:**
```html
<!-- Mallicious user input -->
<img src=x onerror="alert('Hacked')">
<script>fetch('/steal-data')</script>
```

**Prevention:**
1. **HTML Encoding** - Convert special characters to HTML entities
   ```csharp
   string safe = WebUtility.HtmlEncode(userInput);
   // < becomes &lt;, > becomes &gt;, etc.
   ```

2. **Content Security Policy** - HTTP header limiting script execution
   ```html
   <meta http-equiv="Content-Security-Policy"
         content="default-src 'self'; script-src 'self'">
   ```

3. **Never use** `innerHTML`, `innerText` without escaping
   ```javascript
   // ✗ DANGEROUS
   element.innerHTML = userInput;

   // ✓ SAFE
   element.textContent = userInput; // Automatically escapes
   ```

### B. SQL Injection

**Attack Vector:**
```sql
-- Malicious input
Username: ' OR '1'='1
Email: '; DROP TABLE Users; --

-- Results in:
SELECT * FROM Users WHERE Username = '' OR '1'='1'
                                       └─ Always true!
```

**Prevention:**
1. **Parameterized Queries** (Most Important)
   ```csharp
   // ✗ VULNERABLE
   string query = "SELECT * FROM Users WHERE username = '" + username + "'";

   // ✓ SAFE
   string query = "SELECT * FROM Users WHERE username = @username";
   cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = username;
   // Parameters are treated as data, not SQL code
   ```

2. **Stored Procedures** with parameters
   ```sql
   CREATE PROCEDURE usp_GetUser
       @Username NVARCHAR(100)
   AS
   BEGIN
       SELECT * FROM Users WHERE Username = @Username
   END
   ```

3. **Input Validation** - Restrict allowed characters
   ```csharp
   // Only allow alphanumeric and underscore for usernames
   if (!Regex.IsMatch(username, @"^[a-zA-Z0-9_]+$"))
       throw new ArgumentException("Invalid username");
   ```

### C. Command Injection

**Attack Vector:**
```bash
# Malicious input with semicolon
filename: document; rm -rf /
# Results in: process file document; process command rm -rf /
```

**Prevention:**
1. **Avoid shell execution** with user input
   ```csharp
   // ✗ DANGEROUS
   Process.Start($"cmd /c echo {userInput}");

   // ✓ SAFER - Use direct APIs
   File.WriteAllText("output.txt", userInput);
   ```

2. **Use allowlists** for command parameters
3. **Escape/quote** properly if unavoidable

### D. Path Traversal

**Attack Vector:**
```
User enters: "../../../../etc/passwd"
Results in accessing files outside intended directory
```

**Prevention:**
```csharp
string safePath = Path.Combine(baseDirectory, userPath);
safePath = Path.GetFullPath(safePath);

if (!safePath.StartsWith(Path.GetFullPath(baseDirectory)))
    throw new UnauthorizedAccessException("Invalid path");
```

---

## 3. Implementation Examples

### Username Validation
```csharp
// Requirements:
// - 3-100 characters
// - Only letters, numbers, underscores
// - No special characters or spaces

var result = InputValidator.ValidateUsername(username);
if (!result.IsValid)
    return BadRequest(result.ErrorMessage); // "Invalid username"

// result.SanitizedValue is HTML encoded and safe to use
```

### Email Validation
```csharp
// RFC 5322 compliant regex pattern
// - Validates format
// - Handles common TLDs
// - Max length 254 characters

var result = InputValidator.ValidateEmail(email);
if (!result.IsValid)
    return BadRequest(result.ErrorMessage);
```

### Password Validation
```csharp
// Strong password requirements:
// - Minimum 12 characters
// - At least one uppercase letter
// - At least one lowercase letter
// - At least one number
// - At least one special character

var result = InputValidator.ValidatePassword(password);
if (!result.IsValid)
    return BadRequest(result.ErrorMessage);

// Note: Password is NOT returned or stored in plain text
// It should be hashed before storage
```

### General Text Input
```csharp
// Remove control characters
// HTML encode for storage/display
// Check for suspicious patterns

var result = InputValidator.ValidateTextInput(userComment, maxLength: 1000);
if (!result.IsValid)
    return BadRequest(result.ErrorMessage);

// Safe to display or store
string safeComment = result.SanitizedValue;
```

---

## 4. Server-Side Implementation Checklist

- [ ] Validate ALL user input (headers, body, query params, cookies)
- [ ] Use parameterized queries/prepared statements
- [ ] Set input length limits
- [ ] Whitelist allowed characters when possible
- [ ] HTML encode output before displaying
- [ ] URL encode when constructing URLs
- [ ] Use HTTPS for all communications
- [ ] Implement rate limiting
- [ ] Log suspicious activities
- [ ] Keep dependencies updated

---

## 5. Client-Side Implementation Checklist

- [ ] Validate input format immediately (username, email regex)
- [ ] Show real-time validation feedback
- [ ] Enforce max length attributes
- [ ] Use `type="email"` for email inputs
- [ ] Implement password strength indicator
- [ ] Never store sensitive data in localStorage
- [ ] Use CSP (Content Security Policy) headers
- [ ] Sanitize user-generated content
- [ ] Implement CSRF tokens for forms

---

## 6. Key Classes & Methods

### InputValidator (C#)
```csharp
// Validation methods
InputValidator.ValidateUsername(string input) → ValidationResult
InputValidator.ValidateEmail(string input) → ValidationResult
InputValidator.ValidatePassword(string input) → ValidationResult
InputValidator.ValidateTextInput(string input) → ValidationResult
InputValidator.ValidateUrl(string input) → ValidationResult
InputValidator.ValidateNumeric(string input) → ValidationResult

// Detection methods
InputValidator.ContainsSqlInjectionPatterns(string input) → bool
InputValidator.ContainsXssPatterns(string input) → bool

// Utility methods
InputValidator.RemoveControlCharacters(string input) → string
```

### InputValidator (JavaScript)
```javascript
// All validation methods return: { valid: bool, error?: string, sanitized?: string }
InputValidator.validateUsername(username)
InputValidator.validateEmail(email)
InputValidator.validatePassword(password)
InputValidator.validateTextInput(text, maxLength)
InputValidator.validateUrl(url)

// Helper methods
InputValidator.containsXssPatterns(input) → bool
InputValidator.containsSqlInjectionPatterns(input) → bool
InputValidator.htmlEncode(string) → string
InputValidator.sanitizeInput(input, allowedChars) → string
```

---

## 7. Common Mistakes to Avoid

| ❌ Mistake | ✅ Correct Approach |
|-----------|-------------------|
| String concatenation in SQL | Parameterized queries |
| No input validation | Validate all inputs |
| No length limits | Set reasonable max lengths |
| Trusting client-side validation | Always validate server-side |
| Displaying user input as-is | HTML encode all output |
| Using `innerHTML` with user data | Use `textContent` |
| Weak password requirements | Enforce strong passwords |
| No rate limiting | Implement rate limiting |
| Storing passwords in plain text | Use bcrypt/PBKDF2/Argon2 |
| Ignoring HTTPS | Always use HTTPS |

---

## 8. Additional Resources

- **OWASP Top 10**: https://owasp.org/www-project-top-ten/
- **OWASP Cheat Sheets**: https://cheatsheetseries.owasp.org/
- **CWE - Common Weakness Enumeration**: https://cwe.mitre.org/
- **PortSwigger Web Security Academy**: https://portswigger.net/web-security

---

## 9. Testing Your Implementation

### Manual Testing
```
Test with malicious inputs:
- `<script>alert('XSS')</script>`
- `' OR '1'='1`
- `../../../etc/passwd`
- `"; DROP TABLE Users; --`
- Null bytes: `test\x00.txt`
```

### Automated Testing
```csharp
[Test]
public void XssPatternDetection()
{
    Assert.IsTrue(InputValidator.ContainsXssPatterns("<script>"));
}

[Test]
public void SqlInjectionPatternDetection()
{
    Assert.IsTrue(InputValidator.ContainsSqlInjectionPatterns("' OR '1'='1"));
}
```

---

## 10. Incident Response

If you suspect an attack:
1. **Log immediately** with timestamp and user info
2. **Alert security team**
3. **Review access logs** for unusual activity
4. **Rotate credentials** if necessary
5. **Update patches** immediately
6. **Notify users** if data may be compromised

---

## Summary

Input validation and sanitization are critical for web application security. By implementing:
- ✓ Client-side validation (UX)
- ✓ Server-side validation (Security)
- ✓ Parameterized queries (SQL Injection Prevention)
- ✓ Output encoding (XSS Prevention)
- ✓ Input length limits (Buffer Overflow Prevention)

You protect your application and users from the most common attacks.
