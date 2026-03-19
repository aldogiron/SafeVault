/**
 * OWASP SQL Injection Prevention Examples
 * Demonstrates secure ways to handle database queries
 */

using System;
using MySql.Data.MySqlClient;

namespace SafeVault.Security
{
    /// <summary>
    /// Examples of SQL injection prevention techniques
    /// </summary>
    public class SqlInjectionPrevention
    {
        private readonly string _connectionString;

        public SqlInjectionPrevention(string connectionString)
        {
            _connectionString = connectionString;
        }

        // ❌ VULNERABLE - DO NOT USE
        // This code is vulnerable to SQL injection
        public void VulnerableExample(string username)
        {
            using var conn = new MySqlConnection(_connectionString);
            conn.Open();

            // DANGEROUS: String concatenation allows SQL injection
            // An attacker could input: "admin'; DROP TABLE Users; --"
            string query = "SELECT * FROM Users WHERE Username = '" + username + "'";
            using var cmd = new MySqlCommand(query, conn);
            var reader = cmd.ExecuteReader();
        }

        // ✅ SECURE - Use Parameterized Queries
        public void SecureExampleWithParameters(string username)
        {
            using var conn = new MySqlConnection(_connectionString);
            conn.Open();

            // Use parameterized queries - the safest approach
            string query = "SELECT * FROM Users WHERE Username = @username";
            using var cmd = new MySqlCommand(query, conn);

            // Parameters are treated as data, not code
            cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = username;

            var reader = cmd.ExecuteReader();
        }

        // ✅ SECURE - Use Stored Procedures
        public void SecureExampleWithStoredProcedure(string username)
        {
            using var conn = new MySqlConnection(_connectionString);
            conn.Open();

            // Stored procedures with parameters are inherently safe
            using var cmd = new MySqlCommand("usp_GetUserByUsername", conn)
            {
                CommandType = System.Data.CommandType.StoredProcedure
            };

            cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = username;
            var reader = cmd.ExecuteReader();
        }

        // ✅ SECURE - Use ORM (Entity Framework)
        public void SecureExampleWithORM(string username)
        {
            // Using Entity Framework Core - queries are automatically parameterized
            // var user = dbContext.Users.Where(u => u.Username == username).FirstOrDefault();
            // The LINQ query is translated to parameterized SQL automatically
        }

        // ✅ SECURE - Parameterized Login Query (prevents credential-based SQL injection)
        public MySqlDataReader? GetUserByCredentials(string username, string passwordHash)
        {
            var usernameResult = InputValidator.ValidateUsername(username);
            if (!usernameResult.IsValid)
                throw new ArgumentException(usernameResult.ErrorMessage);

            var conn = new MySqlConnection(_connectionString);
            conn.Open();

            const string query = "SELECT UserID, Username, Email FROM Users WHERE Username = @username AND PasswordHash = @passwordHash";
            var cmd = new MySqlCommand(query, conn);
            cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = usernameResult.SanitizedValue;
            cmd.Parameters.Add("@passwordHash", MySqlDbType.VarChar, 255).Value = passwordHash;

            return cmd.ExecuteReader(System.Data.CommandBehavior.CloseConnection);
        }

        // ✅ SECURE - Input Validation + Parameterized Queries
        public void SecureExampleWithValidation(string username, string email)
        {
            // First, validate input
            var usernameResult = InputValidator.ValidateUsername(username);
            var emailResult = InputValidator.ValidateEmail(email);

            if (!usernameResult.IsValid || !emailResult.IsValid)
            {
                throw new ArgumentException("Invalid input");
            }

            // Then, use parameterized queries
            using var conn = new MySqlConnection(_connectionString);
            conn.Open();

            string query = @"INSERT INTO Users (Username, Email, CreatedAt)
                           VALUES (@username, @email, NOW())";

            using var cmd = new MySqlCommand(query, conn);
            cmd.Parameters.Add("@username", MySqlDbType.VarChar, 100).Value = usernameResult.SanitizedValue;
            cmd.Parameters.Add("@email", MySqlDbType.VarChar, 254).Value = emailResult.SanitizedValue;

            cmd.ExecuteNonQuery();
        }
    }
}
