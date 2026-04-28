using AuthService;
using AuthService.Models;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace AuthService.Controllers;

[ApiController]
[Route("[controller]")]
public class AuthController : ControllerBase
{
    private readonly ILogger<AuthController> _logger;
    private readonly JwtSecrets _secrets;

    // TODO: replace with a real user store / identity provider
    private static readonly Dictionary<string, (string Password, string Role)> Users = new()
    {
        ["gc_user"]  = ("userkode",  "user"),
        ["gc_staff"] = ("staffkode", "staff"),
        ["gc_admin"] = ("adminkode", "admin")
    };

    public AuthController(ILogger<AuthController> logger, JwtSecrets secrets)
    {
        _logger = logger;
        _secrets = secrets;
    }

    /// <summary>Authenticates with username and password and returns a JWT on success.</summary>
    [AllowAnonymous]
    [HttpPost("login")]
    public IActionResult Login([FromBody] LoginModel login)
    {
        if (login.Username is null || login.Password is null)
            return BadRequest("Username and password are required.");

        if (!Users.TryGetValue(login.Username, out var entry) || entry.Password != login.Password)
        {
            _logger.LogWarning("Failed login attempt for user {Username}", login.Username);
            return Unauthorized();
        }

        var token = GenerateJwtToken(login.Username, entry.Role);
        _logger.LogInformation("Successful login for {Username} with role {Role}",
            login.Username, entry.Role);

        return Ok(new { token });
    }

    private string GenerateJwtToken(string username, string role)
    {
        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_secrets.Secret));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, username),
            new Claim(ClaimTypes.Role, role)
        };

        var token = new JwtSecurityToken(
            issuer: _secrets.Issuer,
            audience: "http://localhost",
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(60),
            signingCredentials: credentials);

        return new JwtSecurityTokenHandler().WriteToken(token);
    }
}
