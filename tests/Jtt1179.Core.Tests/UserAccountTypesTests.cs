using Xunit;

using Jtt1179.Core;

namespace Jtt1179.Core.Tests;

public class UserAccountTypesTests
{
    [Theory]
    [InlineData(UserAccountTypes.Ordinary, "普通卡")]
    [InlineData(UserAccountTypes.Student, "学生卡")]
    [InlineData(UserAccountTypes.Elderly, "老人卡")]
    [InlineData(UserAccountTypes.Love, "爱心卡")]
    [InlineData(UserAccountTypes.Soldier, "军人卡")]
    [InlineData(UserAccountTypes.Inspection, "巡检卡")]
    public void Describe_KnownTypes_ReturnsChineseNames(byte value, string expected)
    {
        Assert.Equal(expected, UserAccountTypes.Describe(value));
    }

    [Fact]
    public void Describe_Custom_ReturnsCustomHexLabel()
    {
        Assert.Equal("Custom(0xAB)", UserAccountTypes.Describe(0xAB));
    }

    [Fact]
    public void Describe_ReservedLowerBound_ReturnsCustomHexLabel()
    {
        Assert.Equal("Custom(0x97)", UserAccountTypes.Describe(0x97));
    }

    [Theory]
    [InlineData((byte)0x97)]
    [InlineData((byte)0xC8)]
    public void IsReserved_ReservedRange_True(byte value)
    {
        Assert.True(UserAccountTypes.IsReserved(value));
    }

    [Theory]
    [InlineData((byte)0x96)]
    [InlineData((byte)0xC9)]
    public void IsReserved_OutsideReservedRange_False(byte value)
    {
        Assert.False(UserAccountTypes.IsReserved(value));
    }
}
