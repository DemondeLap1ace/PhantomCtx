#include <Windows.h>
#include <string.h>

__declspec(dllimport) int GateFixtureAdd(int left, int right);
__declspec(dllimport) int GateFixtureRecord(const WCHAR* path, int value);

static BOOL proxy_marker_satisfied(void)
{
    WCHAR path[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"PHANTOMCTX_PROXY_MARKER", path,
                                sizeof(path) / sizeof(path[0])) == 0) {
        return TRUE;
    }

    for (int attempt = 0; attempt < 100; attempt++) {
        HANDLE file = CreateFileW(path, GENERIC_READ,
                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (file != INVALID_HANDLE_VALUE) {
            char text[1024] = { 0 };
            DWORD read = 0;
            BOOL ok = ReadFile(file, text, sizeof(text) - 1, &read, NULL);
            CloseHandle(file);
            if (ok) {
                text[read] = '\0';
                if (strstr(text, "payload-start-returned") ||
                    strstr(text, "payload-load-failed=") ||
                    strstr(text, "payload-start-missing")) {
                    return TRUE;
                }
            }
        }
        Sleep(100);
    }
    return FALSE;
}

int wmain(int argc, WCHAR** argv)
{
    (void)argc;
    (void)argv;

    WCHAR resultPath[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"PHANTOMCTX_RESULT_MARKER", resultPath,
                                sizeof(resultPath) / sizeof(resultPath[0])) == 0) {
        return 10;
    }

    int value = GateFixtureAdd(20, 22);
    if (!proxy_marker_satisfied()) return 13;
    if (!GateFixtureRecord(resultPath, value)) return 11;
    return value == 42 ? 0 : 12;
}
