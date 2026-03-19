// Tests/TestInputValidation.cs
using System.Net;
using System.Text.RegularExpressions;
using NUnit.Framework;

[TestFixture]
public class TestInputValidation
{
    // ── helpers (mirrors SubmitController logic) ──────────────────────────────
    private static bool IsValidUsername(string value) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length <= 100 &&
        Regex.IsMatch(value, @"^[a-zA-Z0-9_]+$");

    private static bool IsValidEmail(string value) =>
        !string.IsNullOrWhiteSpace(value) &&
        value.Length <= 100 &&
        Regex.IsMatch(value, @"^[^@\s]+@[^@\s]+\.[^@\s]+$");

    // ── SQL Injection tests ───────────────────────────────────────────────────
    [TestCase("' OR '1'='1")]
    [TestCase("admin'--")]
    [TestCase("1; DROP TABLE Users;--")]
    [TestCase("\" OR \"\"=\"")]
    public void TestForSQLInjection(string maliciousInput)
    {
        Assert.IsFalse(IsValidUsername(maliciousInput),
            $"SQL injection payload should be rejected: {maliciousInput}");
    }

    // ── XSS tests ─────────────────────────────────────────────────────────────
    [TestCase("<script>alert('xss')</script>")]
    [TestCase("<img src=x onerror=alert(1)>")]
    [TestCase("javascript:alert(1)")]
    public void TestForXSS(string maliciousInput)
    {
        // Validation must reject the raw payload
        Assert.IsFalse(IsValidUsername(maliciousInput),
            $"XSS payload should be rejected by validation: {maliciousInput}");

        // Even if it slipped through, HtmlEncode must neutralise it
        string encoded = WebUtility.HtmlEncode(maliciousInput);
        Assert.IsFalse(encoded.Contains("<script") || encoded.Contains("onerror"),
            $"HtmlEncode must neutralise the payload: {maliciousInput}");
    }

    // ── Valid input sanity checks ─────────────────────────────────────────────
    [Test]
    public void TestValidInputIsAccepted()
    {
        Assert.IsTrue(IsValidUsername("john_doe99"));
        Assert.IsTrue(IsValidEmail("john@example.com"));
    }
}
