#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "c_runtime.h"

int phantom_wcscmp(const wchar_t* s1, const wchar_t* s2)
{
    while (*s1 && (*s1 == *s2)) {
        s1++;
        s2++;
    }
    return (int)(*s1 - *s2);
}

int phantom_lstrcmpiW(const wchar_t* s1, const wchar_t* s2)
{
    if (!s1 && !s2) return 0;
    if (!s1) return -1;
    if (!s2) return 1;

    int result = CompareStringOrdinal(s1, -1, s2, -1, TRUE);
    if (result == 0) return phantom_wcscmp(s1, s2);
    return result - CSTR_EQUAL;
}

wchar_t* phantom_wcsdup(const wchar_t* src)
{
    if (!src) return NULL;
    size_t length = wcslen(src);
    wchar_t* destination = (wchar_t*)malloc((length + 1) * sizeof(wchar_t));
    if (!destination) return NULL;
    memcpy(destination, src, (length + 1) * sizeof(wchar_t));
    return destination;
}

wchar_t* phantom_build_quoted_command_line(const wchar_t* path)
{
    if (!path || wcschr(path, L'"')) return NULL;

    size_t length = wcslen(path);
    wchar_t* commandLine = (wchar_t*)calloc(length + 3, sizeof(wchar_t));
    if (!commandLine) return NULL;

    commandLine[0] = L'"';
    memcpy(commandLine + 1, path, length * sizeof(wchar_t));
    commandLine[length + 1] = L'"';
    commandLine[length + 2] = L'\0';
    return commandLine;
}
