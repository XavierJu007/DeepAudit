<?php

namespace app\controller;

use app\service\InvoiceQueryService;
use think\Request;

class InvoiceSearchController
{
    private InvoiceQueryService $queryService;

    public function __construct(InvoiceQueryService $queryService)
    {
        $this->queryService = $queryService;
    }

    public function search(Request $request)
    {
        $keyword = (string) $request->param('keyword', '');
        return json($this->queryService->searchByKeyword($keyword));
    }

    public function filter(Request $request)
    {
        $status = (string) $request->param('status', '');
        return json($this->queryService->listByStatus($status));
    }
}
