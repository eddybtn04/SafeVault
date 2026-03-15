namespace SafeVault.Models;

public class UserEntity
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    // Role for role-based authorization: Admin, User, Guest
    public string Role { get; set; } = "User";
}
