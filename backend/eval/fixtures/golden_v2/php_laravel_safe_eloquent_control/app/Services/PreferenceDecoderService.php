<?php

namespace App\Services;

class PreferenceDecoderService
{
    public function decodeJsonPreferences(string $rawJson): array
    {
        $decoded = json_decode($rawJson, true, 512, JSON_THROW_ON_ERROR);
        return is_array($decoded) ? $decoded : [];
    }

    public function decodeRestrictedLegacyState(string $encoded): array
    {
        $raw = base64_decode($encoded, true);
        if ($raw === false || $raw === '') {
            return [];
        }

        $parsed = unserialize($raw, ['allowed_classes' => false]);
        return is_array($parsed) ? $parsed : [];
    }
}
