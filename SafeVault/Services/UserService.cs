using Microsoft.EntityFrameworkCore;
using SafeVault.Data;
using SafeVault.Models;
using System.Data;
using System.Net;
using System.Text.RegularExpressions;

namespace SafeVault.Services;

public class UserService
{
    private readonly ApplicationDbContext _db;

    public UserService(ApplicationDbContext db)
    {
        _db = db;
    }

    public async Task<UserEntity> RegisterAsync(string username, string password, string role = "User")
    {
        if (string.IsNullOrWhiteSpace(username))
            throw new ArgumentException("username");
        if (string.IsNullOrWhiteSpace(password))
            throw new ArgumentException("password");

        if(ContainsXssRisk(username) || ContainsXssRisk(password))
            throw new ArgumentException("Input contains potentially dangerous content.");


        if (await _db.Users.AnyAsync(u => u.Username == username))
            throw new InvalidOperationException("Username already taken.");

        var user = new UserEntity
        {
            Username = username,
            PasswordHash = PasswordHasher.ComputeHash(password),
            Role = role
        };

        _db.Users.Add(user);
        await _db.SaveChangesAsync();
        return user;
    }

    public async Task<UserEntity?> FindByUsernameAsync(string username)
    {
        return await _db.Users.FirstOrDefaultAsync(u => u.Username == username);
    }

    public async Task<UserEntity?> ValidateCredentialsAsync(string username, string password)
    {
        var hash = PasswordHasher.ComputeHash(password);
        return await _db.Users.FirstOrDefaultAsync(u => u.Username == username && u.PasswordHash == hash);
    }

    public async Task<UserEntity?> ValidateCredentialsWithParameterizedQueryAsync(string username, string password)
    {
        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return null;

        if (ContainsXssRisk(username) || ContainsXssRisk(password))
            throw new ArgumentException("Input contains potentially dangerous content.");


        string allowedSpecialCharacters = "!@#$%^&*?";

        if (!ValidationHelpers.IsValidInput(username) || !ValidationHelpers.IsValidInput(password, allowedSpecialCharacters))

            return null;

        var hash = PasswordHasher.ComputeHash(password);

        var connection = _db.Database.GetDbConnection();
        var openedHere = false;
        if (connection.State != ConnectionState.Open)
        {
            await connection.OpenAsync();
            openedHere = true;
        }

        try
        {
            using var cmd = connection.CreateCommand();
            cmd.CommandText = "SELECT Id, Username FROM Users WHERE Username = @username AND PasswordHash = @hash";
            var p1 = cmd.CreateParameter();
            p1.ParameterName = "@username";
            p1.Value = username;
            cmd.Parameters.Add(p1);

            var p2 = cmd.CreateParameter();
            p2.ParameterName = "@hash";
            p2.Value = hash;
            cmd.Parameters.Add(p2);

            using var reader = await cmd.ExecuteReaderAsync();
            if (await reader.ReadAsync())
            {
                // SELECT now returns Id, Username, Role
                return new UserEntity
                {
                    Id = reader.GetString(0),
                    Username = reader.GetString(1),
                    Role = reader.FieldCount >= 3 && !reader.IsDBNull(2) ? reader.GetString(2) : "User"
                };
            }

            return null;
        }
        finally
        {
            if (openedHere)
                connection.Close();
        }
    }

    public static bool ContainsXssRisk(string? input)
    {
        if (string.IsNullOrEmpty(input)) return false;
        // common XSS indicators: script/style/iframe/object/embed tags, event handlers, javascript: URIs
        return Regex.IsMatch(input,
            @"(?ix)(<\s*(script|style|iframe|object|embed)\b)|(\bon\w+\s*=)|(\bjavascript:)",
            RegexOptions.Singleline);
    }

    public static string SanitizeForHtml(string? input)
    {
        if (string.IsNullOrEmpty(input)) return string.Empty;

        // 1) Remove dangerous elements (script/style/iframe/object/embed)
        var cleaned = Regex.Replace(input, @"(?is)<\s*(script|style|iframe|object|embed)\b.*?>.*?<\s*/\s*\1\s*>", string.Empty);

        // 2) Remove event-handler attributes (on*)
        cleaned = Regex.Replace(cleaned, @"(?is)\s+on\w+\s*=\s*(['""]).*?\1", string.Empty);

        // 3) Neutralize javascript: and data: URIs in attributes
        cleaned = Regex.Replace(cleaned, @"(?i)javascript\s*:", string.Empty);
        cleaned = Regex.Replace(cleaned, @"(?i)data\s*:\s*text\/html", string.Empty);

        // 4) Remove potentially dangerous tags entirely (standalone opening tags)
        cleaned = Regex.Replace(cleaned, @"(?is)<\s*(script|style|iframe|object|embed)\b.*?>", string.Empty);

        // 5) Encode remaining text for safe HTML output
        return WebUtility.HtmlEncode(cleaned);
    }
}
