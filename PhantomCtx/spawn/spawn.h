#pragma once
#include <Windows.h>

BOOL modeSpawn(
    const WCHAR* submode,
    const WCHAR* targetPath,
    const WCHAR* dllName,
    const WCHAR* dllPath,
    const WCHAR* stealFrom
);
