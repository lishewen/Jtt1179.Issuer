// Jtt1179.Tools CLI 入口：参数解析与命令实现全部在 CommandRunner（进程内可测试）。
using Jtt1179.Tools;

return CommandRunner.Run(args, Console.Out, Console.Error);
