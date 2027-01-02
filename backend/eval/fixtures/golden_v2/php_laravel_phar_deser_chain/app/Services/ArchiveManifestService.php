<?php

namespace App\Services;

use App\Support\PharArchiveReader;

class ArchiveManifestService
{
    private PharArchiveReader $reader;

    public function __construct(PharArchiveReader $reader)
    {
        $this->reader = $reader;
    }

    public function restoreManifestPayload(string $encoded)
    {
        if ($encoded === '') {
            return null;
        }

        return $this->reader->deserializeManifest($encoded);
    }

    public function probeArchiveMetadata(string $archivePath): array
    {
        if ($archivePath === '') {
            return ['exists' => false];
        }

        return $this->reader->checkPharManifestExists($archivePath);
    }
}
