using System.ComponentModel.DataAnnotations.Schema;
using Microsoft.EntityFrameworkCore;

namespace CommunityPortal.Services;

[Table("feedback_entries")]
public class FeedbackEntry
{
    public int Id { get; set; }
    public string AuthorName { get; set; } = string.Empty;
    public string MessageHtml { get; set; } = string.Empty;
}

public class FeedbackDbContext : DbContext
{
    public FeedbackDbContext(DbContextOptions<FeedbackDbContext> options) : base(options)
    {
    }

    public DbSet<FeedbackEntry> FeedbackEntries { get; set; } = null!;
}
