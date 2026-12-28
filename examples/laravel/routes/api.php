<?php

use App\Http\Controllers\TrapController;
use Illuminate\Support\Facades\Route;

Route::controller(TrapController::class)->group(function (): void {
    Route::get('admin/backup', 'adminBackup');
    Route::post('login', 'login')->middleware('throttle:30,1');
    Route::get('api/me', 'me');
    Route::get('files', 'files');
});
