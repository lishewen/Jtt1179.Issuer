using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Jtt1179.Host.Migrations;

/// <inheritdoc />
public partial class _20270101051935_AddKeyDeliveredAt : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<DateTimeOffset>(
            name: "DeliveredAt",
            table: "user_keys",
            type: "TEXT",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "DeliveredAt",
            table: "user_keys");
    }
}
