using Jtt1179.Host.Data;
using Microsoft.EntityFrameworkCore;
using Jtt1179.Verifier;

namespace Jtt1179.Host;

/// <summary>
/// 白名单从库加载（WP5.3）：每次 Contains 调用读 issuer_whitelist 最新内容（不缓存）。
/// 白名单行数很小（机构数量级），整表读取后内存比对；接口为同步签名，避免 sync-over-async。
/// </summary>
public sealed class DbInteroperableInstitutions(IssuerDbContext db) : IInteroperableInstitutionSet
{
    public bool Contains(ReadOnlySpan<byte> issuerCode4, ReadOnlySpan<byte> platformNo4)
    {
        foreach (InstitutionWhitelistEntity row in db.InstitutionWhitelist.AsNoTracking().ToList())
        {
            if (row.IssuerCode4.AsSpan().SequenceEqual(issuerCode4)
                && row.PlatformNo4.AsSpan().SequenceEqual(platformNo4))
            {
                return true;
            }
        }

        return false;
    }
}
