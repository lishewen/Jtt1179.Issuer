using System;
using Jtt1179.Issuer;
using Xunit;

namespace Jtt1179.Issuer.Tests;

/// <summary>WP4.3 发码策略验收：9.5 a)c) 规则六用例。</summary>
public class IssuancePolicyTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.FromUnixTimeSeconds(TestIssuer.CreatedAtUtc);

    private static IssuancePolicy NewPolicy(int maxConsecutive = 10, int maxRiskLevel = 2)
        => new(new IssuancePolicyOptions(MaxConsecutiveIssues: maxConsecutive, MaxRiskLevel: maxRiskLevel));

    private static UserRiskState State(
        AccountStatus status = AccountStatus.Active,
        int consecutive = 0,
        bool verifiedRecently = false,
        int riskLevel = 0)
        => new("user-001", status, consecutive, LastIssueAt: null, IdentityVerifiedRecently: verifiedRecently, RiskLevel: riskLevel);

    [Fact]
    public void Evaluate_NormalActive_Allows()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(consecutive: 3), Now);
        Assert.True(decision.Allowed);
        Assert.False(decision.RequiresIdentityVerification);
        Assert.Equal("ok", decision.Reason);
    }

    [Fact]
    public void Evaluate_ConsecutiveLimitWithoutVerification_RequiresIdentityVerification()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(consecutive: 10), Now);
        Assert.False(decision.Allowed);
        Assert.True(decision.RequiresIdentityVerification);
        Assert.Equal("consecutive-limit", decision.Reason);
    }

    [Fact]
    public void Evaluate_ConsecutiveLimitButVerifiedRecently_Allows()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(consecutive: 10, verifiedRecently: true), Now);
        Assert.True(decision.Allowed);
        Assert.False(decision.RequiresIdentityVerification);
        Assert.Equal("ok", decision.Reason);
    }

    [Fact]
    public void Evaluate_FrozenAccount_Denies()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(status: AccountStatus.Frozen), Now);
        Assert.False(decision.Allowed);
        Assert.False(decision.RequiresIdentityVerification);
        Assert.Equal("account-frozen", decision.Reason);
    }

    [Fact]
    public void Evaluate_ClosedAccount_Denies()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(status: AccountStatus.Closed), Now);
        Assert.False(decision.Allowed);
        Assert.False(decision.RequiresIdentityVerification);
        Assert.Equal("account-closed", decision.Reason);
    }

    [Fact]
    public void Evaluate_RiskLevelAboveMax_Denies()
    {
        PolicyDecision decision = NewPolicy().Evaluate(State(riskLevel: 3), Now);
        Assert.False(decision.Allowed);
        Assert.False(decision.RequiresIdentityVerification);
        Assert.Equal("risk-level", decision.Reason);
    }
}
