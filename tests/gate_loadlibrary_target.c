#include <Windows.h>

void WINAPI Entry(void)
{
    WCHAR probeDll[256] = L"phantomctx_gate_probe.dll";
    if (GetEnvironmentVariableW(L"PHANTOMCTX_TEST_DLL", probeDll,
                                sizeof(probeDll) / sizeof(probeDll[0])) == 0) {
        probeDll[0] = L'p';
        probeDll[1] = L'h';
    }
    Sleep(3000);
    HMODULE module = LoadLibraryW(probeDll);
    Sleep(12000);
    if (module) FreeLibrary(module);
    ExitProcess(module ? 0 : 2);
}
