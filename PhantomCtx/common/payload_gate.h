#pragma once
#include <Windows.h>

BOOL PrintTargetImageAnalysis(
    const WCHAR* targetPath,
    const WCHAR* replacedDll
);

BOOL PayloadGateCheck(
    const WCHAR* targetPath,
    const WCHAR* replacedDll,
    const WCHAR* payloadPath
);

BOOL PrintLoadedModulesForPid(
    DWORD pid
);

BOOL PrintLoadedModulesForHandle(
    HANDLE process,
    DWORD pid
);
