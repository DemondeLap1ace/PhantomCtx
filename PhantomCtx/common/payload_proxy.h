#pragma once
#include <Windows.h>

typedef struct _PROXY_OPTIONS {
    const WCHAR* targetPath;
    const WCHAR* replacedDll;
    const WCHAR* originalDll;
    const WCHAR* payloadPath;
    const WCHAR* entryExport;
    const WCHAR* outputDirectory;
    const WCHAR* jsonPath;
    const WCHAR* origName;
    BOOL forwardAllExports;
} PROXY_OPTIONS;

BOOL ProxyAnalyze(const PROXY_OPTIONS* options);
BOOL ProxyGenerate(const PROXY_OPTIONS* options);
BOOL ProxyVerify(const PROXY_OPTIONS* options);
