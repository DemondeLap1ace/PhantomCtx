#include <Windows.h>

__declspec(dllexport) int GateClosureReal(void)
{
    return 1;
}

#pragma comment(linker, "/EXPORT:GateClosureLeaf=gate_closure_dep.GateClosureLeaf")
#pragma comment(linker, "/EXPORT:GateClosureSeed=gate_closure_dep.GateClosureLeaf")

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reason;
    (void)reserved;
    return TRUE;
}
