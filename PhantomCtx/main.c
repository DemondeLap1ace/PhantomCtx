#include <Windows.h>
#include <stdio.h>
#include <wchar.h>

#include "utils\utils.h"
#include "recon\recon.h"
#include "spawn\spawn.h"
#include "runtime\runtime.h"
#include "common\payload_gate.h"
#include "common\payload_proxy.h"
#include "utils\proxy_cli.h"

static WCHAR* get_arg(int argc, WCHAR** argv, const WCHAR* flag)
{
    for (int i = 1; i < argc - 1; i++) {
        if (wcscmp(argv[i], flag) == 0) return argv[i + 1];
    }
    return NULL;
}

static BOOL has_arg(int argc, WCHAR** argv, const WCHAR* flag)
{
    for (int i = 1; i < argc; i++) {
        if (wcscmp(argv[i], flag) == 0) return TRUE;
    }
    return FALSE;
}

static BOOL validate_args(int argc, WCHAR** argv, const WCHAR** validFlags)
{
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == L'-') {
            BOOL known = FALSE;
            for (int j = 0; validFlags[j] != NULL; j++) {
                if (wcscmp(argv[i], validFlags[j]) == 0) {
                    known = TRUE;
                    break;
                }
            }
            if (!known) {
                fwprintf(stderr, L"[ERROR] Unknown argument '%ls'.\n\n", argv[i]);
                return FALSE;
            }
            if (i + 1 < argc) i++;
        } else if (i > 1 &&
                   wcscmp(argv[i - 1], L"-m") != 0 &&
                   wcscmp(argv[i - 1], L"-s") != 0 &&
                   wcscmp(argv[i - 1], L"-p") != 0) {
            fwprintf(stderr, L"[ERROR] Unexpected argument '%ls'.\n\n", argv[i]);
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL report_mode_result(BOOL success)
{
    if (!success)
        fwprintf(stderr, L"[ERROR] Requested operation failed.\n");
    return success;
}

int wmain(int argc, WCHAR** argv)
{
    if (argc < 2) {
        helpPanel();
        return 0;
    }

    if (!has_arg(argc, argv, L"-m")) {
        if (has_arg(argc, argv, L"--help") || has_arg(argc, argv, L"-h")) {
            helpPanel();
            return 0;
        }
        fwprintf(stderr, L"[ERROR] No mode specified. Use -m [MODE].\n\n");
        helpPanel();
        return 1;
    }

    WCHAR* mode = get_arg(argc, argv, L"-m");
    if (!mode) {
        fwprintf(stderr, L"[ERROR] -m requires a mode argument.\n\n");
        helpPanel();
        return 1;
    }

    BOOL wantsHelp = has_arg(argc, argv, L"--help") || has_arg(argc, argv, L"-h");

    if (wcscmp(mode, L"recon") == 0) {
        if (wantsHelp || argc < 4) {
            helpPanelRecon();
            return 0;
        }

        const WCHAR* validFlags[] = { L"-m", L"-s", L"-p", L"--help", L"-h", NULL };
        if (!validate_args(argc, argv, validFlags)) {
            helpPanelRecon();
            return 1;
        }

        WCHAR* submode = get_arg(argc, argv, L"-s");
        WCHAR* target = get_arg(argc, argv, L"-p");
        if (!submode || (wcscmp(submode, L"spawn") != 0 && wcscmp(submode, L"runtime") != 0)) {
            fwprintf(stderr, L"[ERROR] -s must be 'spawn' or 'runtime'.\n\n");
            helpPanelRecon();
            return 1;
        }
        if (!target) {
            fwprintf(stderr, L"[ERROR] Missing required argument -p [PID|PATH].\n\n");
            helpPanelRecon();
            return 1;
        }

        return report_mode_result(modeRecon(submode, target)) ? 0 : 1;
    }

    if (wcscmp(mode, L"gate") == 0) {
        if (wantsHelp || argc < 4) {
            helpPanelGate();
            return 0;
        }

        const WCHAR* validFlags[] = {
            L"-m", L"-p", L"-d", L"--dll-path", L"--help", L"-h", NULL
        };
        if (!validate_args(argc, argv, validFlags)) {
            helpPanelGate();
            return 1;
        }

        WCHAR* target = get_arg(argc, argv, L"-p");
        WCHAR* dllName = get_arg(argc, argv, L"-d");
        WCHAR* dllPath = get_arg(argc, argv, L"--dll-path");
        if (!target || !dllName || !dllPath) {
            fwprintf(stderr,
                     L"[ERROR] gate requires -p <TARGET>, -d <DLL>, and --dll-path <PAYLOAD>.\n\n");
            helpPanelGate();
            return 1;
        }

        return PayloadGateCheck(target, dllName, dllPath) ? 0 : 1;
    }

    if (wcscmp(mode, L"proxy") == 0) {
        if (wantsHelp || argc < 4) {
            helpPanelProxy();
            return 0;
        }

        WCHAR* submode = get_arg(argc, argv, L"-s");
        if (!submode ||
            (wcscmp(submode, L"analyze") != 0 &&
             wcscmp(submode, L"generate") != 0 &&
             wcscmp(submode, L"verify") != 0)) {
            fwprintf(stderr,
                     L"[ERROR] proxy -s must be analyze, generate, or verify.\n\n");
            helpPanelProxy();
            return 1;
        }
        if (!ValidateProxyCli(argc, argv, submode)) {
            helpPanelProxy();
            return 1;
        }

        WCHAR* target = get_arg(argc, argv, L"-p");
        WCHAR* dllName = get_arg(argc, argv, L"-d");
        if (!target || !dllName) {
            fwprintf(stderr,
                     L"[ERROR] proxy requires -p <TARGET> and -d <DLL>.\n\n");
            helpPanelProxy();
            return 1;
        }

        PROXY_OPTIONS options = { 0 };
        options.targetPath = target;
        options.replacedDll = dllName;
        options.originalDll = get_arg(argc, argv, L"--original-dll");
        options.payloadPath = get_arg(argc, argv, L"--payload");
        options.entryExport = get_arg(argc, argv, L"--entry");
        options.outputDirectory = get_arg(argc, argv, L"--out-dir");
        options.jsonPath = get_arg(argc, argv, L"--json");
        options.origName = get_arg(argc, argv, L"--orig-name");
        WCHAR* allExports = get_arg(argc, argv, L"--all-exports");
        if (allExports && _wcsicmp(allExports, L"yes") == 0) {
            options.forwardAllExports = TRUE;
        } else if (allExports && _wcsicmp(allExports, L"no") != 0) {
            fwprintf(stderr, L"[ERROR] --all-exports must be 'yes' or 'no'.\n\n");
            return 1;
        }

        BOOL success = FALSE;
        if (wcscmp(submode, L"analyze") == 0) {
            success = ProxyAnalyze(&options);
        } else if (wcscmp(submode, L"generate") == 0) {
            success = ProxyGenerate(&options);
        } else {
            options.payloadPath = get_arg(argc, argv, L"--dll-path");
            success = ProxyVerify(&options);
        }
        return success ? 0 : 1;
    }

    if (wcscmp(mode, L"spawn") == 0 || wcscmp(mode, L"runtime") == 0) {
        BOOL isSpawn = wcscmp(mode, L"spawn") == 0;
        if (wantsHelp || argc < 4) {
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 0;
        }

        const WCHAR* validFlags[] = {
            L"-m", L"-s", L"-p", L"-d", L"--dll-path",
            L"--steal-from", L"--help", L"-h", NULL
        };
        if (!validate_args(argc, argv, validFlags)) {
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }

        WCHAR* submode = get_arg(argc, argv, L"-s");
        WCHAR* target = get_arg(argc, argv, L"-p");
        WCHAR* dllName = get_arg(argc, argv, L"-d");
        WCHAR* dllPath = get_arg(argc, argv, L"--dll-path");
        WCHAR* stealFrom = get_arg(argc, argv, L"--steal-from");

        BOOL validSubmode = submode &&
            (wcscmp(submode, L"steal-context") == 0 ||
             wcscmp(submode, L"add-entry") == 0 ||
             wcscmp(submode, L"patch-entry") == 0);
        if (!validSubmode) {
            fwprintf(stderr,
                     L"[ERROR] -s must be steal-context, add-entry, or patch-entry.\n\n");
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }
        if (!target) {
            fwprintf(stderr, L"[ERROR] Missing required argument -p.\n\n");
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }
        if (!dllName) {
            fwprintf(stderr, L"[ERROR] Missing required argument -d <DLL>.\n\n");
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }
        if (!dllPath) {
            fwprintf(stderr, L"[ERROR] Missing required argument --dll-path <PATH>.\n\n");
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }
        if (wcscmp(submode, L"steal-context") == 0 && !stealFrom) {
            fwprintf(stderr,
                     L"[ERROR] Submode 'steal-context' requires --steal-from <PROCESS_NAME>.\n\n");
            if (isSpawn) helpPanelSpawn(); else helpPanelRuntime();
            return 1;
        }

        BOOL success = isSpawn
            ? modeSpawn(submode, target, dllName, dllPath, stealFrom)
            : modeRuntime(submode, target, dllName, dllPath, stealFrom);
        return report_mode_result(success) ? 0 : 1;
    }

    fwprintf(stderr, L"[ERROR] Unknown mode '%ls'.\n\n", mode);
    helpPanel();
    return 1;
}
