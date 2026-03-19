using System;
using System.Collections.Generic;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace SafeVault.Security
{
    /// <summary>
    /// Comprehensive input validation and sanitization utility.
    /// Prevents XSS, SQL injection, and other common attacks.
    /// </summary>
    public static class InputValidator
    {
        // Maximum lengths to prevent buffer overflow attacks
        private const int MaxUsernameLength = 100;
        private const int MaxEmailLength = 254;
        private const int MaxUrlLength = 2048;
        private const int MaxInputLength = 5000;

        // Regex patterns with strict matching
        private static readonly Regex UsernamePattern = new(@"^[a-zA-Z0-9_]{3,100}$", RegexOptions.Compiled);
        private static readonly Regex EmailPattern = new(@"^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$", RegexOptions.Compiled);
        private static readonly Regex AlphanumericPattern = new(@"^[a-zA-Z0-9\s\-._]+$", RegexOptions.Compiled);
        private static readonly Regex UrlPattern = new(@"^https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b([-a-zA-Z0-9()@:%_\+.~#?&//=]*)$", RegexOptions.Compiled);

        // Characters that could indicate injection attacks
        private static readonly HashSet<string> DangerousCharacters = new()
        {
            "<", ">", "&", "'", "\"", ";", "--", "/*", "*/", "xp_", "sp_"
        };

        /// <summary>
        /// Validates and sanitizes a username.
        /// </summary>
        public static ValidationResult ValidateUsername(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("Username cannot be empty.");

            if (input.Length > MaxUsernameLength)
                return ValidationResult.Failure($"Username exceeds maximum length of {MaxUsernameLength}.");

            if (!UsernamePattern.IsMatch(input))
                return ValidationResult.Failure("Username can only contain letters, numbers, and underscores (3-100 chars).");

            if (ContainsDangerousPatterns(input))
                return ValidationResult.Failure("Username contains invalid characters or patterns.");

            return ValidationResult.Success(WebUtility.HtmlEncode(input));
        }

        /// <summary>
        /// Validates and sanitizes an email address.
        /// </summary>
        public static ValidationResult ValidateEmail(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("Email cannot be empty.");

            var trimmed = input.Trim().ToLowerInvariant();

            if (trimmed.Length > MaxEmailLength)
                return ValidationResult.Failure($"Email exceeds maximum length of {MaxEmailLength}.");

            if (!EmailPattern.IsMatch(trimmed))
                return ValidationResult.Failure("Invalid email format.");

            if (ContainsDangerousPatterns(trimmed))
                return ValidationResult.Failure("Email contains potentially malicious patterns.");

            return ValidationResult.Success(WebUtility.HtmlEncode(trimmed));
        }

        /// <summary>
        /// Validates and sanitizes a password.
        /// Enforces strong password requirements.
        /// </summary>
        public static ValidationResult ValidatePassword(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("Password cannot be empty.");

            if (input.Length < 12)
                return ValidationResult.Failure("Password must be at least 12 characters long.");

            if (input.Length > MaxInputLength)
                return ValidationResult.Failure("Password is too long.");

            // Require uppercase, lowercase, numbers, and special characters
            if (!Regex.IsMatch(input, @"[A-Z]"))
                return ValidationResult.Failure("Password must contain at least one uppercase letter.");

            if (!Regex.IsMatch(input, @"[a-z]"))
                return ValidationResult.Failure("Password must contain at least one lowercase letter.");

            if (!Regex.IsMatch(input, @"[0-9]"))
                return ValidationResult.Failure("Password must contain at least one number.");

            if (!Regex.IsMatch(input, @"[!@#$%^&*()_+\-=\[\]{};:'"",.<>?/\\|`~]"))
                return ValidationResult.Failure("Password must contain at least one special character.");

            // Don't encode passwords - they're hashed, not stored as-is
            return ValidationResult.Success(input);
        }

        /// <summary>
        /// Validates and sanitizes general text input (comments, descriptions, etc.).
        /// Removes potentially harmful characters.
        /// </summary>
        public static ValidationResult ValidateTextInput(string? input, int maxLength = MaxInputLength)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("Input cannot be empty.");

            if (input.Length > maxLength)
                return ValidationResult.Failure($"Input exceeds maximum length of {maxLength}.");

            // Remove null bytes and other control characters
            var sanitized = RemoveControlCharacters(input);

            // HTML encode to prevent XSS
            var encoded = WebUtility.HtmlEncode(sanitized);

            if (ContainsSuspiciousPatterns(encoded))
                return ValidationResult.Failure("Input contains potentially harmful content.");

            return ValidationResult.Success(encoded);
        }

        /// <summary>
        /// Validates a URL format.
        /// </summary>
        public static ValidationResult ValidateUrl(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("URL cannot be empty.");

            if (input.Length > MaxUrlLength)
                return ValidationResult.Failure($"URL exceeds maximum length of {MaxUrlLength}.");

            if (!UrlPattern.IsMatch(input))
                return ValidationResult.Failure("Invalid URL format. Only HTTP and HTTPS are allowed.");

            return ValidationResult.Success(WebUtility.HtmlEncode(input));
        }

        /// <summary>
        /// Validates a numeric input.
        /// </summary>
        public static ValidationResult ValidateNumeric(string? input, int? minValue = null, int? maxValue = null)
        {
            if (string.IsNullOrWhiteSpace(input))
                return ValidationResult.Failure("Input cannot be empty.");

            if (!int.TryParse(input, out var value))
                return ValidationResult.Failure("Input must be a valid number.");

            if (minValue.HasValue && value < minValue)
                return ValidationResult.Failure($"Value must be at least {minValue}.");

            if (maxValue.HasValue && value > maxValue)
                return ValidationResult.Failure($"Value must not exceed {maxValue}.");

            return ValidationResult.Success(value.ToString());
        }

        /// <summary>
        /// Detects potential SQL injection patterns.
        /// </summary>
        public static bool ContainsSqlInjectionPatterns(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var sqlPatterns = new[]
            {
                @"('|--|\||;|\*|or\s+1\s*=\s*1|union\s+select|drop\s+table|exec\s*\(|execute\s*\(|script|javascript|onerror|onload)",
            };

            foreach (var pattern in sqlPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Detects XSS attack patterns.
        /// </summary>
        public static bool ContainsXssPatterns(string? input)
        {
            if (string.IsNullOrWhiteSpace(input))
                return false;

            var xssPatterns = new[]
            {
                @"<script[^>]*>.*?</script>",
                @"javascript\s*:",
                @"on\w+\s*=",
                @"<iframe[^>]*>",
                @"<object[^>]*>",
                @"<embed[^>]*>",
                @"<img[^>]*onerror",
                @"<svg[^>]*onload",
                @"<body[^>]*onload",
                @"<input[^>]*onfocus",
            };

            foreach (var pattern in xssPatterns)
            {
                if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Removes control characters and null bytes.
        /// </summary>
        public static string RemoveControlCharacters(string input)
        {
            if (string.IsNullOrEmpty(input))
                return input;

            var sb = new StringBuilder();
            foreach (var c in input)
            {
                // Allow normal characters, spaces, and common punctuation
                if (!char.IsControl(c) && c != '\0')
                    sb.Append(c);
            }

            return sb.ToString();
        }

        /// <summary>
        /// Helper: Check for dangerous character sequences.
        /// </summary>
        private static bool ContainsDangerousPatterns(string input)
        {
            foreach (var dangerous in DangerousCharacters)
            {
                if (input.Contains(dangerous, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Helper: Check for suspicious patterns (combination of checks).
        /// </summary>
        private static bool ContainsSuspiciousPatterns(string input)
        {
            return ContainsSqlInjectionPatterns(input) ||
                   ContainsXssPatterns(input) ||
                   ContainsDangerousPatterns(input);
        }
    }

    /// <summary>
    /// Result object for validation operations.
    /// </summary>
    public class ValidationResult
    {
        public bool IsValid { get; private set; }
        public string? SanitizedValue { get; private set; }
        public string? ErrorMessage { get; private set; }

        public static ValidationResult Success(string sanitizedValue) =>
            new() { IsValid = true, SanitizedValue = sanitizedValue };

        public static ValidationResult Failure(string errorMessage) =>
            new() { IsValid = false, ErrorMessage = errorMessage };
    }
}
