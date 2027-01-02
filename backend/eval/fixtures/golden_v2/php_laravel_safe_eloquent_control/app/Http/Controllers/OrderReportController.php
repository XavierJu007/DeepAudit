<?php

namespace App\Http\Controllers;

use App\Services\OrderQueryService;
use App\Services\PreferenceDecoderService;
use Illuminate\Http\Request;

class OrderReportController
{
    private OrderQueryService $queryService;
    private PreferenceDecoderService $decoderService;

    public function __construct(
        OrderQueryService $queryService,
        PreferenceDecoderService $decoderService
    ) {
        $this->queryService = $queryService;
        $this->decoderService = $decoderService;
    }

    public function listOrders(Request $request)
    {
        $validated = $request->validate([
            'status' => 'required|string|in:pending,paid,shipped',
            'min_total_cents' => 'nullable|integer|min:0|max:10000000',
        ]);
        $tenantId = (int) $request->user()->tenant_id;
        $minTotal = (int) ($validated['min_total_cents'] ?? 0);

        return response()->json([
            'orders' => $this->queryService->listTenantOrders(
                $tenantId,
                (string) $validated['status'],
                $minTotal
            ),
        ]);
    }

    public function parsePreferences(Request $request)
    {
        $validated = $request->validate([
            'format' => 'required|string|in:json,legacy',
            'payload' => 'required|string|max:4096',
        ]);

        if ($validated['format'] === 'legacy') {
            $prefs = $this->decoderService->decodeRestrictedLegacyState($validated['payload']);
        } else {
            $prefs = $this->decoderService->decodeJsonPreferences($validated['payload']);
        }

        return response()->json(['preferences' => $prefs]);
    }
}
