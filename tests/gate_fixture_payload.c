#include <Windows.h>

static void write_marker(void)
{
    WCHAR path[MAX_PATH] = { 0 };
    if (GetEnvironmentVariableW(L"PHANTOMCTX_PAYLOAD_MARKER", path,
                                sizeof(path) / sizeof(path[0])) == 0) {
        return;
    }

    const char text[] = "payload-start=42\n";
    HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    WriteFile(file, text, (DWORD)(sizeof(text) - 1), &written, NULL);
    CloseHandle(file);
}

__declspec(dllexport) int __stdcall StartW(void)
{
    write_marker();
    return 42;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
