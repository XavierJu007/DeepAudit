using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.EntityFrameworkCore;

namespace CommunityPortal.Services;

public interface IFeedbackService
{
    Task<FeedbackEntry> SaveFeedbackAsync(string authorName, string messageHtml);
    Task<List<FeedbackEntry>> ListEntriesAsync();
}

public class FeedbackService : IFeedbackService
{
    private readonly FeedbackDbContext _db;

    public FeedbackService(FeedbackDbContext db)
    {
        _db = db;
    }

    public async Task<FeedbackEntry> SaveFeedbackAsync(string authorName, string messageHtml)
    {
        var entry = new FeedbackEntry
        {
            AuthorName = authorName,
            MessageHtml = messageHtml
        };
        _db.FeedbackEntries.Add(entry);
        await _db.SaveChangesAsync();
        return entry;
    }

    public Task<List<FeedbackEntry>> ListEntriesAsync()
    {
        return _db.FeedbackEntries.AsNoTracking().ToListAsync();
    }
}
