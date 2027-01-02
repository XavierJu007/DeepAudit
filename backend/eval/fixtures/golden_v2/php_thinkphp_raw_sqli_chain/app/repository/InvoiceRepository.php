<?php

namespace app\repository;

use think\facade\Db;

class InvoiceRepository
{
    public function findRawByKeyword(string $keyword): array
    {
        $sql = "SELECT id, invoice_no, total_cents FROM invoices WHERE title LIKE '%" . $keyword . "%'";
        return Db::query($sql);
    }

    public function findWhereRawStatus(string $status): array
    {
        return Db::name('invoices')
            ->whereRaw("status = '" . $status . "'")
            ->select()
            ->toArray();
    }
}
