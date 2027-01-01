using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using Microsoft.IdentityModel.Tokens;

namespace Jtt1179.Host.Auth;

/// <summary>
/// JWT 签发（WP5.2）：HS256，claims = sub/jti/device/role（admin 才有 role）；
/// 有效期 = 签发时刻 + Jwt:LifetimeMinutes。验证端（JwtBearer）校验 Issuer/Audience/Lifetime，ClockSkew 10s。
/// </summary>
public sealed class JwtTokenIssuer
{
    private readonly SigningCredentials _credentials;
    private readonly JwtSecurityTokenHandler _handler = new();

    public JwtTokenIssuer(byte[] signingKey, string issuer, string audience, TimeSpan lifetime)
    {
        _credentials = new SigningCredentials(new SymmetricSecurityKey(signingKey), SecurityAlgorithms.HmacSha256);
        Issuer = issuer;
        Audience = audience;
        Lifetime = lifetime;
    }

    public string Issuer { get; }

    public string Audience { get; }

    public TimeSpan Lifetime { get; }

    /// <summary>签发 JWT；返回（token, 到期时刻）。</summary>
    public (string Token, DateTimeOffset ExpiresAt) Issue(Guid userId, Guid jti, string deviceId, string? role, DateTimeOffset now)
    {
        List<Claim> claims =
        [
            new("sub", userId.ToString()),
            new("jti", jti.ToString()),
            new("device", deviceId),
        ];
        if (role is not null)
        {
            claims.Add(new Claim("role", role));
        }

        DateTimeOffset expiresAt = now + Lifetime;
        var token = new JwtSecurityToken(
            issuer: Issuer,
            audience: Audience,
            claims: claims,
            notBefore: now.UtcDateTime,
            expires: expiresAt.UtcDateTime,
            signingCredentials: _credentials);
        return (_handler.WriteToken(token), expiresAt);
    }
}
