<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

class Order extends Model
{
    protected $table = 'orders';

    protected $fillable = [
        'tenant_id',
        'reference_code',
        'status',
        'total_cents',
    ];
}
