using Microsoft.EntityFrameworkCore;
using MultiSubManager.Data.Entities;

namespace MultiSubManager.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    public DbSet<SystemConfig> SystemConfigs => Set<SystemConfig>();
    public DbSet<AppUser> Users => Set<AppUser>();
    public DbSet<SubscriptionSource> SubscriptionSources => Set<SubscriptionSource>();
    public DbSet<PersonalNode> PersonalNodes => Set<PersonalNode>();
    public DbSet<NodeOverride> NodeOverrides => Set<NodeOverride>();
    public DbSet<PolicyGroup> PolicyGroups => Set<PolicyGroup>();
    public DbSet<BuiltinRule> BuiltinRules => Set<BuiltinRule>();
    public DbSet<RuleOverride> RuleOverrides => Set<RuleOverride>();
    public DbSet<CustomRule> CustomRules => Set<CustomRule>();
    public DbSet<RegistrationCode> RegistrationCodes => Set<RegistrationCode>();
    public DbSet<MailToken> MailTokens => Set<MailToken>();
    public DbSet<RateLimitEntry> RateLimitEntries => Set<RateLimitEntry>();
    public DbSet<BuildLogRecord> BuildLogs => Set<BuildLogRecord>();
    public DbSet<AuditLog> AuditLogs => Set<AuditLog>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<AppUser>(e =>
        {
            e.Property(u => u.Username).UseCollation("NOCASE");
            e.Property(u => u.Email).UseCollation("NOCASE");
            e.HasIndex(u => u.Username).IsUnique();
            e.HasIndex(u => u.Email).IsUnique();
            e.HasIndex(u => u.SubToken).IsUnique();
            e.HasIndex(u => u.SsoSubject).IsUnique();
        });

        modelBuilder.Entity<SubscriptionSource>(e =>
        {
            e.HasIndex(s => new { s.OwnerId, s.SourceKey }).IsUnique();
            e.HasOne(s => s.Owner)
                .WithMany(u => u.Sources)
                .HasForeignKey(s => s.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PersonalNode>(e =>
        {
            e.HasIndex(n => new { n.OwnerId, n.NodeKey }).IsUnique();
            e.HasOne(n => n.Owner)
                .WithMany(u => u.PersonalNodes)
                .HasForeignKey(n => n.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<NodeOverride>(e =>
        {
            e.HasIndex(o => new { o.OwnerId, o.NodeSignatureHash }).IsUnique();
            e.HasOne(o => o.Owner)
                .WithMany(u => u.NodeOverrides)
                .HasForeignKey(o => o.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<PolicyGroup>(e =>
        {
            e.HasIndex(g => new { g.OwnerId, g.Name }).IsUnique();
            e.HasOne(g => g.Owner)
                .WithMany(u => u.PolicyGroups)
                .HasForeignKey(g => g.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<RuleOverride>(e =>
        {
            e.HasIndex(r => new { r.OwnerId, r.RuleKey }).IsUnique();
            e.HasOne(r => r.Owner)
                .WithMany(u => u.RuleOverrides)
                .HasForeignKey(r => r.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<CustomRule>(e =>
        {
            e.HasIndex(r => new { r.OwnerId, r.SortOrder });
            e.HasOne(r => r.Owner)
                .WithMany(u => u.CustomRules)
                .HasForeignKey(r => r.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<MailToken>(e =>
        {
            e.HasIndex(t => t.ExpiresAt);
            e.HasOne(t => t.User)
                .WithMany(u => u.MailTokens)
                .HasForeignKey(t => t.UserId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        modelBuilder.Entity<BuildLogRecord>(e =>
        {
            e.HasIndex(b => new { b.OwnerId, b.CreatedAt });
            e.HasIndex(b => new { b.OwnerId, b.Id });
            e.HasOne(b => b.Owner)
                .WithMany(u => u.BuildLogs)
                .HasForeignKey(b => b.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
