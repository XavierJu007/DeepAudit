<?php

use App\Http\Controllers\ArchiveImportController;
use App\Http\Middleware\RequireOperatorSession;
use Illuminate\Support\Facades\Route;

Route::post('/archives/import', [ArchiveImportController::class, 'importManifest'])
    ->middleware(RequireOperatorSession::class);

Route::post('/archives/inspect', [ArchiveImportController::class, 'inspectBundle'])
    ->middleware(RequireOperatorSession::class);
