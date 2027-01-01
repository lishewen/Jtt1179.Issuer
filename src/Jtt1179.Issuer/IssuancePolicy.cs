namespace Jtt1179.Issuer;

/// <summary>用户账户状态。</summary>
public enum AccountStatus { Active, Frozen, Closed }

/// <summary>用户风控状态（发码平台维护；ConsecutiveIssuesInWindow 为当前窗口内连续生码次数）。</summary>
public sealed record UserRiskState(
    string UserId,
    AccountStatus Status,
    int ConsecutiveIssuesInWindow,
    DateTimeOffset? LastIssueAt,
    bool IdentityVerifiedRecently,
    int RiskLevel);

/// <summary>发码策略裁决：是否放行、是否需要身份验证、原因短码。</summary>
public sealed record PolicyDecision(bool Allowed, bool RequiresIdentityVerification, string Reason);

/// <summary>发码策略选项（9.5 a) 时效可配；c) 连续生码上限与风控等级上限）。</summary>
public sealed record IssuancePolicyOptions(
    int MaxConsecutiveIssues = 10,
    TimeSpan Window = default,
    ushort DefaultValidSeconds = 60,
    int MaxRiskLevel = 2);

/// <summary>
/// 发码策略（9.5 a)c)）：账户关闭/冻结直接拒绝 → 风控等级超上限拒绝 →
/// 窗口内连续生码达到上限且近期未验证身份时要求身份验证 → 其余放行。
/// </summary>
public sealed class IssuancePolicy(IssuancePolicyOptions options)
{
    /// <summary>评估生码请求；now 用于平台侧窗口推进（裁决本身由窗口内计数与身份验证标记决定）。</summary>
    public PolicyDecision Evaluate(UserRiskState state, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(state);

        if (state.Status == AccountStatus.Closed)
        {
            return new PolicyDecision(false, false, "account-closed");
        }

        if (state.Status == AccountStatus.Frozen)
        {
            return new PolicyDecision(false, false, "account-frozen");
        }

        if (state.RiskLevel > options.MaxRiskLevel)
        {
            return new PolicyDecision(false, false, "risk-level");
        }

        if (state.ConsecutiveIssuesInWindow >= options.MaxConsecutiveIssues && !state.IdentityVerifiedRecently)
        {
            return new PolicyDecision(false, true, "consecutive-limit");
        }

        return new PolicyDecision(true, false, "ok");
    }
}
