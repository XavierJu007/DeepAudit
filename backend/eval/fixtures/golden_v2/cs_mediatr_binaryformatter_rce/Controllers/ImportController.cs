using System.Threading;
using System.Threading.Tasks;
using LegacyImport.Services;
using MediatR;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace LegacyImport.Controllers;

public sealed record ImportEnvelopeRequest(string Base64Payload, string SourceSystem);

[ApiController]
[Route("api/[controller]")]
[Authorize]
public class ImportController : ControllerBase
{
    private readonly ISender _sender;

    public ImportController(ISender sender)
    {
        _sender = sender;
    }

    [HttpPost("restore")]
    public async Task<IActionResult> RestoreArchive(
        [FromBody] ImportEnvelopeRequest request,
        CancellationToken cancellationToken)
    {
        var summary = await _sender.Send(
            new ImportArchiveCommand(request.Base64Payload, request.SourceSystem),
            cancellationToken);
        return Ok(summary);
    }
}
