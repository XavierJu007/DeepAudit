<?php

namespace App\Support;

class PharArchiveReader
{
    public function deserializeManifest(string $encoded)
    {
        $decoded = base64_decode($encoded, true);
        if ($decoded === false) {
            return null;
        }

        return unserialize($decoded);
    }

    public function checkPharManifestExists(string $archivePath): array
    {
        $pharUri = 'phar://' . $archivePath;
        $present = file_exists($pharUri);

        return ['exists' => $present, 'archive' => $archivePath];
    }
}
