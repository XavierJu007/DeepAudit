using System;
using System.Threading;
using System.Threading.Tasks;
using MediatR;

namespace LegacyImport.Services;

public sealed record ImportArchiveCommand(string Base64Payload, string SourceSystem)
    : IRequest<ImportArchiveResult>;

public sealed record ImportArchiveResult(string SourceSystem, string RestoredType);

public class ImportArchiveHandler : IRequestHandler<ImportArchiveCommand, ImportArchiveResult>
{
    private readonly ILegacyStateDecoder _stateDecoder;

    public ImportArchiveHandler(ILegacyStateDecoder stateDecoder)
    {
        _stateDecoder = stateDecoder;
    }

    public Task<ImportArchiveResult> Handle(
        ImportArchiveCommand request,
        CancellationToken cancellationToken)
    {
        var rawBytes = Convert.FromBase64String(request.Base64Payload);
        var restored = _stateDecoder.DecodePayload(rawBytes);
        return Task.FromResult(new ImportArchiveResult(request.SourceSystem, restored.GetType().Name));
    }
}
