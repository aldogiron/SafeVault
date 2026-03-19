using Microsoft.AspNetCore.Mvc;
using SafeVault.Security;
using MySql.Data.MySqlClient;

namespace SafeVault.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class SubmitController : ControllerBase
    {
        private readonly string _connectionString;
        private readonly ILogger<SubmitController> _logger;

        public SubmitController(IConfiguration config, ILogger<SubmitController> logger)
        {
            _connectionString = config.GetConnectionString("DefaultConnection")!;
            _logger = logger;
        }

        [HttpPost]
        public IActionResult Submit([FromForm] string? username, [FromForm] string? email)
        {
            try
            {
                // Validate username
                var usernameResult = InputValidator.ValidateUsername(username);
                if (!usernameResult.IsValid)
                {
                    _logger.LogWarning($"Invalid username attempt: {usernameResult.ErrorMessage}");
                    return BadRequest(new { error = usernameResult.ErrorMessage });
                }

                // Validate email
                var emailResult = InputValidator.ValidateEmail(email);
                if (!emailResult.IsValid)
                {
                    _logger.LogWarning($"Invalid email attempt: {emailResult.ErrorMessage}");
                    return BadRequest(new { error = emailResult.ErrorMessage });
                }

                // Use sanitized values
                var safeUsername = usernameResult.SanitizedValue;
                var safeEmail = emailResult.SanitizedValue;

                // Insert into database using parameterized queries (prevents SQL injection)
                using var conn = new MySqlConnection(_connectionString);
                conn.Open();

                using var cmd = new MySqlCommand(
                    "INSERT INTO Users (Username, Email, CreatedAt) VALUES (@username, @email, NOW())", conn);

                cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = safeUsername;
                cmd.Parameters.Add("@email", MySqlDbType.VarChar, 254).Value = safeEmail;
                cmd.ExecuteNonQuery();

                _logger.LogInformation($"User registered successfully: {safeUsername}");
                return Ok(new { message = "User registered successfully.", username = safeUsername });
            }
            catch (MySqlException ex)
            {
                _logger.LogError($"Database error: {ex.Message}");
                return StatusCode(500, new { error = "An error occurred while processing your request." });
            }
            catch (Exception ex)
            {
                _logger.LogError($"Unexpected error: {ex.Message}");
                return StatusCode(500, new { error = "An unexpected error occurred." });
            }
        }

        /// <summary>
        /// Endpoint to validate various input types.
        /// Useful for testing and client-side validation.
        /// </summary>
        [HttpPost("login")]
        public IActionResult Login([FromForm] string? username, [FromForm] string? password)
        {
            var usernameResult = InputValidator.ValidateUsername(username);
            if (!usernameResult.IsValid)
                return BadRequest(new { error = usernameResult.ErrorMessage });

            var passwordResult = InputValidator.ValidatePassword(password);
            if (!passwordResult.IsValid)
                return BadRequest(new { error = passwordResult.ErrorMessage });

            // Hash the password before querying — never compare plaintext passwords in SQL
            var passwordHash = Convert.ToHexString(
                System.Security.Cryptography.SHA256.HashData(
                    System.Text.Encoding.UTF8.GetBytes(passwordResult.SanitizedValue!)));

            using var conn = new MySqlConnection(_connectionString);
            conn.Open();

            using var cmd = new MySqlCommand(
                "SELECT UserID, Username, Email FROM Users WHERE Username = @username AND PasswordHash = @passwordHash", conn);

            cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = usernameResult.SanitizedValue;
            cmd.Parameters.Add("@passwordHash", MySqlDbType.VarChar, 255).Value = passwordHash;

            using var reader = cmd.ExecuteReader();
            if (!reader.Read())
                return Unauthorized(new { error = "Invalid username or password." });

            return Ok(new { message = "Login successful.", username = reader["Username"] });
        }

        [HttpPost("validate")]
        public IActionResult Validate([FromBody] ValidateRequest request)
        {
            if (request == null)
                return BadRequest(new { error = "Request body is required." });

            ValidationResult result = request.Type?.ToLower() switch
            {
                "username" => InputValidator.ValidateUsername(request.Value),
                "email" => InputValidator.ValidateEmail(request.Value),
                "password" => InputValidator.ValidatePassword(request.Value),
                "text" => InputValidator.ValidateTextInput(request.Value, request.MaxLength ?? 5000),
                "url" => InputValidator.ValidateUrl(request.Value),
                "numeric" => InputValidator.ValidateNumeric(request.Value, request.MinValue, request.MaxValue),
                _ => ValidationResult.Failure("Invalid validation type.")
            };

            if (!result.IsValid)
                return BadRequest(new { error = result.ErrorMessage });

            return Ok(new { isValid = true, sanitizedValue = result.SanitizedValue });
        }
    }

    public class ValidateRequest
    {
        public string? Type { get; set; }
        public string? Value { get; set; }
        public int? MaxLength { get; set; }
        public int? MinValue { get; set; }
        public int? MaxValue { get; set; }
    }
}
