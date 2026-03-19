/**
 * Client-side Input Validation Helper
 * Prevents common injection attacks and validates data format
 * IMPORTANT: Server-side validation is essential - never trust client-side validation alone
 */

const InputValidator = {
    /**
     * Validates username format
     */
    validateUsername(username) {
        if (!username || username.trim().length === 0) {
            return { valid: false, error: "Username cannot be empty." };
        }

        if (username.length < 3 || username.length > 100) {
            return { valid: false, error: "Username must be 3-100 characters." };
        }

        if (!/^[a-zA-Z0-9_]+$/.test(username)) {
            return { valid: false, error: "Username can only contain letters, numbers, and underscores." };
        }

        return { valid: true, sanitized: this.htmlEncode(username) };
    },

    /**
     * Validates email format
     */
    validateEmail(email) {
        if (!email || email.trim().length === 0) {
            return { valid: false, error: "Email cannot be empty." };
        }

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return { valid: false, error: "Invalid email format." };
        }

        if (email.length > 254) {
            return { valid: false, error: "Email is too long." };
        }

        return { valid: true, sanitized: this.htmlEncode(email.toLowerCase()) };
    },

    /**
     * Validates password strength
     */
    validatePassword(password) {
        if (!password || password.length === 0) {
            return { valid: false, error: "Password cannot be empty." };
        }

        if (password.length < 12) {
            return { valid: false, error: "Password must be at least 12 characters." };
        }

        if (!(/[A-Z]/.test(password))) {
            return { valid: false, error: "Password must contain uppercase letters." };
        }

        if (!(/[a-z]/.test(password))) {
            return { valid: false, error: "Password must contain lowercase letters." };
        }

        if (!(/[0-9]/.test(password))) {
            return { valid: false, error: "Password must contain numbers." };
        }

        if (!(/[!@#$%^&*()_+\-=\[\]{};:'"",.<>?/\\|`~]/.test(password))) {
            return { valid: false, error: "Password must contain special characters." };
        }

        // Don't encode or return passwords
        return { valid: true };
    },

    /**
     * Validates general text input
     */
    validateTextInput(input, maxLength = 5000) {
        if (!input || input.trim().length === 0) {
            return { valid: false, error: "Input cannot be empty." };
        }

        if (input.length > maxLength) {
            return { valid: false, error: `Input must not exceed ${maxLength} characters.` };
        }

        // Check for XSS patterns
        if (this.containsXssPatterns(input)) {
            return { valid: false, error: "Input contains potentially harmful content." };
        }

        return { valid: true, sanitized: this.htmlEncode(input) };
    },

    /**
     * Validates URL format
     */
    validateUrl(url) {
        if (!url || url.trim().length === 0) {
            return { valid: false, error: "URL cannot be empty." };
        }

        try {
            const urlObj = new URL(url);
            // Only allow HTTP and HTTPS
            if (!['http:', 'https:'].includes(urlObj.protocol)) {
                return { valid: false, error: "Only HTTP and HTTPS URLs are allowed." };
            }

            return { valid: true, sanitized: url };
        } catch (e) {
            return { valid: false, error: "Invalid URL format." };
        }
    },

    /**
     * Detects XSS attack patterns
     */
    containsXssPatterns(input) {
        const xssPatterns = [
            /<script[^>]*>.*?<\/script>/gi,
            /javascript\s*:/gi,
            /on\w+\s*=/gi,
            /<iframe[^>]*>/gi,
            /<object[^>]*>/gi,
            /<embed[^>]*>/gi,
        ];

        return xssPatterns.some(pattern => pattern.test(input));
    },

    /**
     * Detects SQL injection patterns
     */
    containsSqlInjectionPatterns(input) {
        const sqlPatterns = [
            /'|--|\*|;|or\s+1\s*=\s*1|union\s+select|drop\s+table|exec\s*\(|execute\s*\(/gi,
        ];

        return sqlPatterns.some(pattern => pattern.test(input));
    },

    /**
     * HTML encodes a string to prevent XSS
     */
    htmlEncode(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    },

    /**
     * HTML decodes a string
     */
    htmlDecode(str) {
        const txt = document.createElement('textarea');
        txt.innerHTML = str;
        return txt.value;
    },

    /**
     * Removes null bytes and control characters
     */
    removeControlCharacters(str) {
        return str.replace(/[\x00-\x1F\x7F]/g, '');
    },

    /**
     * Sanitizes input by removing dangerous characters
     */
    sanitizeInput(input, allowedChars = 'alphanumeric') {
        let pattern;
        switch (allowedChars) {
            case 'alphanumeric':
                pattern = /[^a-zA-Z0-9\s\-._]/g;
                break;
            case 'email':
                pattern = /[^a-zA-Z0-9@._\-]/g;
                break;
            case 'url':
                pattern = /[^a-zA-Z0-9:/?#\[\]@!$&'()*+,;=.\-_~%]/g;
                break;
            default:
                pattern = /[\x00-\x1F\x7F]/g;
        }

        return input.replace(pattern, '');
    }
};

// Export for use in other scripts
if (typeof module !== 'undefined' && module.exports) {
    module.exports = InputValidator;
}
