using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Jtt1179.Host.Migrations;

/// <inheritdoc />
public partial class _20270101031547_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "ca_keys",
            columns: table => new
            {
                CenterCaPublicKeyIndex = table.Column<byte>(type: "INTEGER", nullable: false),
                PublicKey = table.Column<byte[]>(type: "BLOB", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_ca_keys", x => x.CenterCaPublicKeyIndex);
            });

        migrationBuilder.CreateTable(
            name: "institution_whitelist",
            columns: table => new
            {
                IssuerCode4 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 4, nullable: false),
                PlatformNo4 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 4, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_institution_whitelist", x => new { x.IssuerCode4, x.PlatformNo4 });
            });

        migrationBuilder.CreateTable(
            name: "issued_codes",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                UserId = table.Column<Guid>(type: "TEXT", nullable: false),
                Mode = table.Column<string>(type: "TEXT", maxLength: 8, nullable: false),
                CreatedAtUtc = table.Column<long>(type: "INTEGER", nullable: false),
                ValidSeconds = table.Column<int>(type: "INTEGER", nullable: false),
                IssuedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                CodeHash = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 32, nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_issued_codes", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "issuer_profile",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                IssuerCode4 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 4, nullable: false),
                PlatformNo4 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 4, nullable: false),
                Certificate = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 117, nullable: false),
                ProtectedIssuerPrivateKey = table.Column<string>(type: "TEXT", nullable: false),
                Sm2UserId = table.Column<string>(type: "TEXT", nullable: true),
                UpdatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_issuer_profile", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "login_sessions",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                UserId = table.Column<Guid>(type: "TEXT", nullable: false),
                DeviceId = table.Column<string>(type: "TEXT", maxLength: 64, nullable: false),
                IssuedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                ExpiresAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                RevokedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_login_sessions", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "users",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                AccountNo16 = table.Column<string>(type: "TEXT", fixedLength: true, maxLength: 16, nullable: false),
                UserAccountNo10 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 10, nullable: false),
                AccountType = table.Column<byte>(type: "INTEGER", nullable: false),
                Phone = table.Column<string>(type: "TEXT", maxLength: 32, nullable: true),
                PasswordHash = table.Column<string>(type: "TEXT", maxLength: 256, nullable: false),
                Status = table.Column<int>(type: "INTEGER", nullable: false),
                RiskLevel = table.Column<int>(type: "INTEGER", nullable: false),
                IdentityVerifiedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                ConsecutiveIssues = table.Column<int>(type: "INTEGER", nullable: false),
                WindowStartedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true),
                CreatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_users", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "user_keys",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                UserId = table.Column<Guid>(type: "TEXT", nullable: false),
                PublicKey33 = table.Column<byte[]>(type: "BLOB", fixedLength: true, maxLength: 33, nullable: false),
                ProtectedPrivateKey = table.Column<string>(type: "TEXT", nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: false),
                RevokedAt = table.Column<DateTimeOffset>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_user_keys", x => x.Id);
                table.ForeignKey(
                    name: "FK_user_keys_users_UserId",
                    column: x => x.UserId,
                    principalTable: "users",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_issued_codes_UserId",
            table: "issued_codes",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_login_sessions_UserId",
            table: "login_sessions",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_user_keys_UserId",
            table: "user_keys",
            column: "UserId");

        migrationBuilder.CreateIndex(
            name: "IX_users_AccountNo16",
            table: "users",
            column: "AccountNo16",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_users_Phone",
            table: "users",
            column: "Phone",
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "ca_keys");

        migrationBuilder.DropTable(
            name: "institution_whitelist");

        migrationBuilder.DropTable(
            name: "issued_codes");

        migrationBuilder.DropTable(
            name: "issuer_profile");

        migrationBuilder.DropTable(
            name: "login_sessions");

        migrationBuilder.DropTable(
            name: "user_keys");

        migrationBuilder.DropTable(
            name: "users");
    }
}
