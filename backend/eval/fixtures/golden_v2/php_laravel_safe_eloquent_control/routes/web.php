<?php

use App\Http\Controllers\OrderReportController;
use Illuminate\Support\Facades\Route;

Route::get('/orders', [OrderReportController::class, 'listOrders'])
    ->middleware('auth:sanctum');

Route::post('/orders/preferences', [OrderReportController::class, 'parsePreferences'])
    ->middleware('auth:sanctum');
