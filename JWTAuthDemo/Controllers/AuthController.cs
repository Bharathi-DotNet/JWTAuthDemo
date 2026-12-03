using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity.Data;
using Microsoft.AspNetCore.Mvc;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

namespace JWTAuthDemo.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AuthController : Controller
    {
        private readonly IConfiguration _config;

        public AuthController(IConfiguration config)
        {
            _config = config;
        }

        // 1. LOGIN: Validates dummy user & generates a signed JWT
        [HttpPost("login")]
        public IActionResult Login([FromBody] LoginRequest request)
        {
            // Dummy users (just like a billing app: Admin & Cashier)
            string? role = (request.Email, request.Password) switch
            {
                ("admin", "1234") => "Admin",
                ("cashier", "1234") => "Cashier",
                _ => null
            };

            if (role is null)
                return Unauthorized("Invalid username or password");

            var token = GenerateJwtToken(request.Email, role);
            return Ok(new { accessToken = token });
        }
        // 2. PUBLIC: Anyone can call this (No [Authorize])
        [HttpGet("public")]
        public IActionResult PublicEndpoint() =>
            Ok("Anyone can see this — no token needed.");

        // 3. PROTECTED: Any valid JWT works (Admin or Cashier)
        [Authorize]
        [HttpGet("profile")]
        public IActionResult Profile()
        {
            var name = User.Identity?.Name;
            var role = User.FindFirst(ClaimTypes.Role)?.Value;
            var tenantId = User.FindFirst("tenantId")?.Value;

            return Ok(new { Message = "You are authenticated!", name, role, tenantId });
        }
        // 4. ROLE-PROTECTED: Only Admin works; Cashier gets 403 Forbidden
        [Authorize(Roles = "Admin")]
        [HttpGet("admin-only")]
        public IActionResult AdminOnly() =>
            Ok("Welcome Admin — you have full access!");

        private string GenerateJwtToken(string username, string role)
        {
            var jwt = _config.GetSection("Jwt");
            var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt["Key"]!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

            var claims = new List<Claim>
        {
            new Claim(ClaimTypes.Name, username),
            new Claim(ClaimTypes.Role, role),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString()), // Unique Token ID
            new Claim("tenantId", "STORE-001") // Custom claim (like your billing app)
        };

            var expires = DateTime.UtcNow.AddMinutes(double.Parse(jwt["AccessTokenMinutes"]!));

            var token = new JwtSecurityToken(
                issuer: jwt["Issuer"],
                audience: jwt["Audience"],
                claims: claims,
                expires: expires,
                signingCredentials: creds
            );

            return new JwtSecurityTokenHandler().WriteToken(token);
        }
    }
}
