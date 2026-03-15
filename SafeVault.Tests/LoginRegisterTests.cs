using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Text.Json;
using Xunit;
using Microsoft.AspNetCore.Mvc.Testing;

public class LoginRegisterTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly WebApplicationFactory<Program> _factory;

    public LoginRegisterTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
    }

    [Fact]
    public async Task Register_CreatesUser_And_AllowsAccessToAuthenticatedEndpoint()
    {
        var client = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = true });

        var form = new Dictionary<string, string>
        {
            ["Username"] = "testuser",
            ["Password"] = "Test123!"
        };

        var resp = await client.PostAsync("/Register", new FormUrlEncodedContent(form));
        Assert.True(resp.IsSuccessStatusCode, "Register POST should succeed");

        // After registration the app signs in the user. Call an authenticated endpoint.
        var me = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);

        var doc = JsonDocument.Parse(await me.Content.ReadAsStringAsync());
        Assert.Equal("testuser", doc.RootElement.GetProperty("name").GetString());
    }

    [Fact]
    public async Task Login_WithValidCredentials_Succeeds()
    {
        var factoryClientOptions = new WebApplicationFactoryClientOptions { AllowAutoRedirect = true };

        // Register a new user first
        var clientForRegister = _factory.CreateClient(factoryClientOptions);
        var username = "loginuser";
        var password = "Login123!";
        var registerForm = new Dictionary<string, string>
        {
            ["Username"] = username,
            ["Password"] = password
        };

        var regResp = await clientForRegister.PostAsync("/Register", new FormUrlEncodedContent(registerForm));
        Assert.True(regResp.IsSuccessStatusCode, "Register POST should succeed");

        // Use a fresh client (new session) to test login process
        var client = _factory.CreateClient(factoryClientOptions);
        var loginForm = new Dictionary<string, string>
        {
            ["Username"] = username,
            ["Password"] = password
        };

        var loginResp = await client.PostAsync("/Login", new FormUrlEncodedContent(loginForm));
        Assert.True(loginResp.IsSuccessStatusCode, "Login POST should succeed");

        var me = await client.GetAsync("/api/me");
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);

        var doc = JsonDocument.Parse(await me.Content.ReadAsStringAsync());
        Assert.Equal(username, doc.RootElement.GetProperty("name").GetString());
    }
}
