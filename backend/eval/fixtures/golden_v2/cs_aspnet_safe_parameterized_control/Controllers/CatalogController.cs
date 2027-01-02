using System.Text.Encodings.Web;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using SafePortal.Services;

namespace SafePortal.Controllers;

public sealed record CatalogQueryRequest(string Category, int Limit);

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class CatalogController : Controller
{
    private readonly ICatalogService _catalogService;

    public CatalogController(ICatalogService catalogService)
    {
        _catalogService = catalogService;
    }

    [HttpPost("search")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Search([FromBody] CatalogQueryRequest request)
    {
        var payload = JsonSerializer.Serialize(request);
        var items = await _catalogService.SearchCatalogAsync(payload);
        return Ok(items);
    }

    [HttpGet("summary")]
    public IActionResult Summary([FromQuery] string title, [FromQuery] string notes)
    {
        var model = new ProductViewModel(
            0,
            HtmlEncoder.Default.Encode(title ?? string.Empty),
            HtmlEncoder.Default.Encode(notes ?? string.Empty));
        return View(model);
    }
}
