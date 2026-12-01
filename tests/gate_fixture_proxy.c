#include <Windows.h>
#include <wchar.h>

typedef int (WINAPI *START_W)(void);

static WCHAR g_markerPath[MAX_PATH];
static WCHAR g_payloadPath[MAX_PATH];

static void append_marker(const WCHAR* line)
{
    if (!g_markerPath[0] || !line) return;

    char utf8[1024] = { 0 };
    int length = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8,
                                     (int)sizeof(utf8), NULL, NULL);
    if (length <= 1) return;

    HANDLE file = CreateFileW(g_markerPath, FILE_APPEND_DATA,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    WriteFile(file, utf8, (DWORD)(length - 1), &written, NULL);
    CloseHandle(file);
}

static DWORD WINAPI payload_thread(LPVOID parameter)
{
    (void)parameter;
    append_marker(L"proxy-loaded\n");

    HMODULE payload = LoadLibraryW(g_payloadPath);
    if (!payload) {
        WCHAR line[128] = { 0 };
        swprintf_s(line, sizeof(line) / sizeof(line[0]),
                   L"payload-load-failed=%lu\n", GetLastError());
        append_marker(line);
        return 1;
    }
    append_marker(L"payload-loaded\n");

    START_W start = (START_W)GetProcAddress(payload, "StartW");
    if (!start) {
        append_marker(L"payload-start-missing\n");
        return 2;
    }

    append_marker(L"payload-start-called\n");
    int result = start();

    WCHAR line[128] = { 0 };
    swprintf_s(line, sizeof(line) / sizeof(line[0]),
               L"payload-start-returned=%d\n", result);
    append_marker(line);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        GetEnvironmentVariableW(L"PHANTOMCTX_PROXY_MARKER", g_markerPath,
                                sizeof(g_markerPath) / sizeof(g_markerPath[0]));
        GetEnvironmentVariableW(L"PHANTOMCTX_PAYLOAD_PATH", g_payloadPath,
                                sizeof(g_payloadPath) / sizeof(g_payloadPath[0]));
        if (!g_payloadPath[0]) append_marker(L"payload-path-missing\n");

        HANDLE thread = CreateThread(NULL, 0, payload_thread, NULL, 0, NULL);
        if (thread) CloseHandle(thread);
        else append_marker(L"payload-thread-failed\n");
    }
    return TRUE;
}
