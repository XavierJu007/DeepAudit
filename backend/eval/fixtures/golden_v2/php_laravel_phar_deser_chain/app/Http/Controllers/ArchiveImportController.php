<?php

namespace App\Http\Controllers;

use App\Services\ArchiveManifestService;
use Illuminate\Http\Request;

class ArchiveImportController
{
    private ArchiveManifestService $manifestService;

    public function __construct(ArchiveManifestService $manifestService)
    {
        $this->manifestService = $manifestService;
    }

    public function importManifest(Request $request)
    {
        $encoded = (string) $request->input('manifest_blob', '');
        return response()->json([
            'manifest' => $this->manifestService->restoreManifestPayload($encoded),
        ]);
    }

    public function inspectBundle(Request $request)
    {
        $archivePath = (string) $request->input('archive_path', '');
        return response()->json(
            $this->manifestService->probeArchiveMetadata($archivePath)
        );
    }
}
