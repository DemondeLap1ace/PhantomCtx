#include <Windows.h>

__declspec(dllimport) int GateClosureSeed(int value);

int wmain(void)
{
    return GateClosureSeed(41) == 42 ? 0 : 1;
}
