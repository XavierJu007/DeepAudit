<?php

use app\controller\InvoiceSearchController;
use think\facade\Route;

Route::get('/invoices/search', [InvoiceSearchController::class, 'search']);
Route::post('/invoices/filter', 'InvoiceSearchController@filter');
