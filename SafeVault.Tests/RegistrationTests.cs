using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.Extensions.DependencyInjection;
using SafeVault.Data;
using SafeVault.Services;
using SafeVault.Models;
using Xunit;

namespace SafeVault.Tests;

public class RegistrationTests : IClassFixture<CustomWebApplicationFactory>
{
    private readonly CustomWebApplicationFactory _factory;

    public RegistrationTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Register_CreatesUser_AndRedirects()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        var form = new Dictionary<string, string>
        {
            { "username", "testuser" },
            { "password", "Pass123$" }
        };

        var response = await client.PostAsync("/Account/Register", new FormUrlEncodedContent(form));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);

        // verify user exists in the test database
        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var user = await db.Users.FirstOrDefaultAsync(u => u.Username == "testuser");
        Assert.NotNull(user);
        Assert.Equal(PasswordHasher.ComputeHash("Pass123$"), user.PasswordHash);
        Assert.Equal("User", user.Role);
    }

    [Fact]
    public async Task Register_DuplicateUsername_ReturnsViewWithError()
    {
        // Seed a user
        using (var scope = _factory.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            db.Users.Add(new UserEntity { Username = "dupuser", PasswordHash = PasswordHasher.ComputeHash("x") });
            db.SaveChanges();
        }

        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        var form = new Dictionary<string, string>
        {
            { "username", "dupuser" },
            { "password", "Pass123$" }
        };

        var response = await client.PostAsync("/Account/Register", new FormUrlEncodedContent(form));

        // Controller returns View() on error => 200 OK
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var content = await response.Content.ReadAsStringAsync();
        Assert.Contains("Username already taken", content);
    }
}
