using System.Threading.Tasks;
using CommunityPortal.Services;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace CommunityPortal.Controllers;

[Authorize]
[Route("feedback")]
public class FeedbackController : Controller
{
    private readonly IFeedbackService _feedbackService;

    public FeedbackController(IFeedbackService feedbackService)
    {
        _feedbackService = feedbackService;
    }

    [HttpPost("submit")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Submit([FromForm] string authorName, [FromForm] string messageHtml)
    {
        await _feedbackService.SaveFeedbackAsync(authorName, messageHtml);
        return RedirectToAction(nameof(Index));
    }

    [HttpGet("")]
    public async Task<IActionResult> Index()
    {
        var entries = await _feedbackService.ListEntriesAsync();
        return View(entries);
    }
}
