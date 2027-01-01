using Xunit;

namespace Jtt1179.Host.IntegrationTests;

public class PlaceholderTests
{
    [Fact]
    public void Smoke_Should_Pass()
    {
        Assert.Equal(2, 1 + 1);
    }
}
