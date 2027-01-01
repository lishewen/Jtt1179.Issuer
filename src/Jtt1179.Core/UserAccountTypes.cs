namespace Jtt1179.Core;

/// <summary>用户账户类型取值（JT/T 978.2—2023 表 A.1 DF11 第 20 字节卡种类型）。</summary>
public static class UserAccountTypes
{
    /// <summary>普通卡。</summary>
    public const byte Ordinary = 0x01;

    /// <summary>学生卡。</summary>
    public const byte Student = 0x02;

    /// <summary>老人卡。</summary>
    public const byte Elderly = 0x03;

    /// <summary>爱心卡（2015 版为测试卡，2023 版改定）。</summary>
    public const byte Love = 0x04;

    /// <summary>军人卡。</summary>
    public const byte Soldier = 0x05;

    /// <summary>巡检卡。</summary>
    public const byte Inspection = 0x96;

    /// <summary>判断是否规范保留值（0x97～0xC8），发码时不应使用。</summary>
    public static bool IsReserved(byte value) => value is >= 0x97 and <= 0xC8;

    /// <summary>返回卡种中文名；规范保留值与自定义值返回 "Custom(0xNN)"（NN 两位大写十六进制）。</summary>
    public static string Describe(byte value) => value switch
    {
        Ordinary => "普通卡",
        Student => "学生卡",
        Elderly => "老人卡",
        Love => "爱心卡",
        Soldier => "军人卡",
        Inspection => "巡检卡",
        _ => $"Custom(0x{value:X2})",
    };
}
