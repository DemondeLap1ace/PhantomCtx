#include <Windows.h>

__declspec(dllexport) int GateClosureLeaf(int value)
{
    return value + 1;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
