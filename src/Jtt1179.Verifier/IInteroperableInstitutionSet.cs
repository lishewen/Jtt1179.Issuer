namespace Jtt1179.Verifier;

/// <summary>
/// 互联互通机构白名单（6.3.2 c)：受理终端验证发卡机构代码及发码平台编号是否为互联互通机构）。
/// 发卡机构代码与证书发卡机构标识按同值处理（OPEN-QUESTIONS Q4），比对码内第 6/7 字段。
/// </summary>
public interface IInteroperableInstitutionSet
{
    /// <summary>（发卡机构代码, 发码平台编号）是否在白名单内（精确匹配）。</summary>
    bool Contains(ReadOnlySpan<byte> issuerCode4, ReadOnlySpan<byte> platformNo4);
}
