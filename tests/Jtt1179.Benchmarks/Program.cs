using BenchmarkDotNet.Configs;
using BenchmarkDotNet.Diagnosers;
using BenchmarkDotNet.Jobs;
using BenchmarkDotNet.Running;
using BenchmarkDotNet.Toolchains.InProcess.Emit;
using Microsoft.AspNetCore.Mvc.Testing;

// 自定义 exe 入口时 WAF 无法自动定位被测应用内容根（xunit.v3 运行器场景才自动解析），
// 显式声明：入口程序集位置上溯 5 级到仓库根 → src/Jtt1179.Host，以 csproj 存在性校验。
[assembly: WebApplicationFactoryContentRoot("Jtt1179.Host", "../../../../../src/Jtt1179.Host", "Jtt1179.Host.csproj", "1")]

namespace Jtt1179.Benchmarks;

// WP6.2 基准入口（显式类避免生成与 Jtt1179.Host 全局 Program 同名的 top-level Program）：
//   dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --filter '*'   → BenchmarkDotNet
//   dotnet run -c Release --project tests/Jtt1179.Benchmarks -- --latency      → 端到端时延模式
// 向量按 "仓库根运行" 约定从 CWD/vectors 读取（与 WP5.4 偏离 9 一致）。
internal static class EntryPoint
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Contains("--latency"))
        {
            return await LatencyHarness.RunAsync();
        }

        // 显式 InProcessEmit 工具链：BDN 0.15.8 未识别 net11.0（CsProj SDK 校验崩溃），
        // 属性方式 [InProcess] 在该路径不生效，故代码级配置；3 预热 5 迭代 + MemoryDiagnoser。
        var job = Job.Default
            .WithWarmupCount(3)
            .WithIterationCount(5)
            .WithToolchain(InProcessEmitToolchain.Instance);
        var config = ManualConfig.Create(DefaultConfig.Instance)
            .AddJob(job)
            .AddDiagnoser(MemoryDiagnoser.Default);
        BenchmarkSwitcher.FromAssembly(typeof(EntryPoint).Assembly).Run(args, config);
        return 0;
    }
}
