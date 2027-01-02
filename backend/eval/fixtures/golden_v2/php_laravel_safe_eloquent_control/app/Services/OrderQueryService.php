<?php

namespace App\Services;

use App\Models\Order;

class OrderQueryService
{
    public function listTenantOrders(int $tenantId, string $status, int $minTotalCents): array
    {
        return Order::query()
            ->where('tenant_id', '=', $tenantId)
            ->where('status', '=', $status)
            ->whereRaw('total_cents >= ?', [$minTotalCents])
            ->orderBy('id', 'desc')
            ->limit(25)
            ->get(['id', 'reference_code', 'status', 'total_cents'])
            ->toArray();
    }
}
