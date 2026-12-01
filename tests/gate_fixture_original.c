#include <Windows.h>
#include <stdio.h>

__declspec(dllexport) int GateFixtureAdd(int left, int right)
{
    return left + right;
}

__declspec(dllexport) int GateFixtureRecord(const WCHAR* path, int value)
{
    if (!path || !path[0]) return 0;

    char text[32] = { 0 };
    int length = sprintf_s(text, sizeof(text), "%d\n", value);
    if (length <= 0) return 0;

    HANDLE file = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ,
                              NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return 0;

    DWORD written = 0;
    BOOL ok = WriteFile(file, text, (DWORD)length, &written, NULL);
    CloseHandle(file);
    return ok && written == (DWORD)length;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
