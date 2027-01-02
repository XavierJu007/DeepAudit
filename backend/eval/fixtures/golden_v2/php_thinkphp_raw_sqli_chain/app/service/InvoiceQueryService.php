<?php

namespace app\service;

use app\repository\InvoiceRepository;

class InvoiceQueryService
{
    private InvoiceRepository $repository;

    public function __construct(InvoiceRepository $repository)
    {
        $this->repository = $repository;
    }

    public function searchByKeyword(string $keyword): array
    {
        return $this->repository->findRawByKeyword($keyword);
    }

    public function listByStatus(string $status): array
    {
        return $this->repository->findWhereRawStatus($status);
    }
}
