#pragma once
// Compatibility shim — wraps our inline_hook.h to match the Dobby API
// so hooks.cpp doesn't need changes.

#include "inline_hook.h"

static inline int DobbyHook(void* address, void* replace_func, void** origin_func) {
    return hook::inline_hook(address, replace_func, origin_func) ? 0 : -1;
}

static inline int DobbyDestroy(void* address) {
    // Not implemented — hooks are permanent
    return -1;
}
