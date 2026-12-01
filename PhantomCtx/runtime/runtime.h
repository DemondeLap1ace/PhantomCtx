#pragma once
#include <Windows.h>

BOOL modeRuntime(
    const WCHAR* submode,
    const WCHAR* targetName,
    const WCHAR* dllName,
    const WCHAR* dllPath,
    const WCHAR* stealFrom
);
