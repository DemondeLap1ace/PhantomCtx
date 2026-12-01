#include <Windows.h>
#include <stdio.h>
#include <wchar.h>

#include "proxy_cli.h"

typedef struct _PROXY_FLAG {
    const WCHAR* name;
    BOOL takesValue;
    BOOL analyze;
    BOOL generate;
    BOOL verify;
} PROXY_FLAG;

static const PROXY_FLAG g_proxyFlags[] = {
    { L"-m",             TRUE,  TRUE, TRUE, TRUE },
    { L"-s",             TRUE,  TRUE, TRUE, TRUE },
    { L"-p",             TRUE,  TRUE, TRUE, TRUE },
    { L"-d",             TRUE,  TRUE, TRUE, TRUE },
    { L"--original-dll", TRUE,  TRUE, TRUE, TRUE },
    { L"--payload",      TRUE,  TRUE, TRUE, FALSE },
    { L"--entry",        TRUE,  TRUE, TRUE, FALSE },
    { L"--out-dir",      TRUE,  FALSE, TRUE, FALSE },
    { L"--json",         TRUE,  TRUE, TRUE, FALSE },
    { L"--all-exports",  TRUE,  TRUE, TRUE, TRUE },
    { L"--orig-name",    TRUE,  TRUE, TRUE, TRUE },
    { L"--dll-path",     TRUE,  FALSE, FALSE, TRUE },
    { L"--help",         FALSE, TRUE, TRUE, TRUE },
    { L"-h",             FALSE, TRUE, TRUE, TRUE }
};

static const PROXY_FLAG* find_proxy_flag(const WCHAR* name)
{
    for (size_t i = 0; i < sizeof(g_proxyFlags) / sizeof(g_proxyFlags[0]); i++) {
        if (wcscmp(g_proxyFlags[i].name, name) == 0) return &g_proxyFlags[i];
    }
    return NULL;
}

static BOOL proxy_flag_allowed(const PROXY_FLAG* flag, const WCHAR* submode)
{
    if (!flag || !submode) return FALSE;
    if (wcscmp(submode, L"analyze") == 0) return flag->analyze;
    if (wcscmp(submode, L"generate") == 0) return flag->generate;
    if (wcscmp(submode, L"verify") == 0) return flag->verify;
    return FALSE;
}

static BOOL proxy_has_arg(int argc, WCHAR** argv, const WCHAR* flag)
{
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], flag) == 0) return TRUE;
    }
    return FALSE;
}

BOOL ValidateProxyCli(int argc, WCHAR** argv, const WCHAR* submode)
{
    if (!argv || !submode) return FALSE;

    for (int i = 1; i < argc; i++) {
        if (argv[i][0] != L'-') {
            fwprintf(stderr, L"[ERROR] Unexpected proxy argument '%ls'.\n\n", argv[i]);
            return FALSE;
        }

        const PROXY_FLAG* flag = find_proxy_flag(argv[i]);
        if (!flag) {
            fwprintf(stderr, L"[ERROR] Unknown proxy argument '%ls'.\n\n", argv[i]);
            return FALSE;
        }
        if (!proxy_flag_allowed(flag, submode)) {
            fwprintf(stderr, L"[ERROR] Proxy option '%ls' is not valid for '%ls'.\n\n",
                     argv[i], submode);
            return FALSE;
        }
        if (flag->takesValue) {
            if (i + 1 >= argc) {
                fwprintf(stderr, L"[ERROR] Proxy option '%ls' requires a value.\n\n", argv[i]);
                return FALSE;
            }
            i++;
        }
    }

    if (proxy_has_arg(argc, argv, L"--entry") &&
        !proxy_has_arg(argc, argv, L"--payload")) {
        fwprintf(stderr, L"[ERROR] --entry requires --payload.\n\n");
        return FALSE;
    }
    return TRUE;
}
