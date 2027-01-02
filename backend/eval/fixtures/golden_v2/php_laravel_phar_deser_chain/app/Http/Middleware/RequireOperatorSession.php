<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

class RequireOperatorSession
{
    public function handle(Request $request, Closure $next)
    {
        if (!$request->attributes->get('operator_id')) {
            abort(401, 'Unauthorized');
        }

        return $next($request);
    }
}
