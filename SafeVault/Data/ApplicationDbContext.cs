using Microsoft.EntityFrameworkCore;
using SafeVault.Models;

namespace SafeVault.Data;

public class ApplicationDbContext : DbContext
{
    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : base(options)
    {
    }

    public DbSet<UserEntity> Users { get; set; } = null!;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        modelBuilder.Entity<UserEntity>(eb =>
        {
            eb.ToTable("Users");
            eb.HasKey(u => u.Id);
            eb.HasIndex(u => u.Username).IsUnique();
            eb.Property(u => u.Username).IsRequired();
            eb.Property(u => u.PasswordHash).IsRequired();
            eb.Property(u => u.Role).IsRequired().HasMaxLength(32).HasDefaultValue("User");
        });
    }
}
