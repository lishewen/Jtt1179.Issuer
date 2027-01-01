using Jtt1179.Host.Data;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;

namespace Jtt1179.Host.IntegrationTests;

/// <summary>
/// WP5.1 测试基建：SQLite 内存库，连接保持打开（连接关闭即销毁库）；
/// EnsureCreated 建表后可反复开新上下文读写同一库。
/// </summary>
public sealed class HostTestDb : IDisposable
{
    public HostTestDb()
    {
        Connection = new SqliteConnection("DataSource=:memory:");
        Connection.Open();
        Context = CreateContext();
        Context.Database.EnsureCreated();
    }

    public SqliteConnection Connection { get; }

    public IssuerDbContext Context { get; }

    /// <summary>同一内存库上的新上下文（验证持久化跨上下文可见）。</summary>
    public IssuerDbContext CreateContext()
    {
        var options = new DbContextOptionsBuilder<IssuerDbContext>()
            .UseSqlite(Connection)
            .Options;
        return new IssuerDbContext(options);
    }

    public void Dispose()
    {
        Context.Dispose();
        Connection.Dispose();
    }
}
