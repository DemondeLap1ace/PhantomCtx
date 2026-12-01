#pragma once
#include <wchar.h>
#include <Windows.h>

wchar_t* phantom_wcsdup(
    const wchar_t* src
);

wchar_t* phantom_build_quoted_command_line(
    const wchar_t* path
);

int phantom_wcscmp(
    const wchar_t* s1,
    const wchar_t* s2
);

int phantom_lstrcmpiW(
    const wchar_t* s1,
    const wchar_t* s2
);
