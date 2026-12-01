#include <Windows.h>
#include <stdio.h>
#include <stdlib.h>

#include "recon.h"
#include "..\common\dynamic_resolution.h"
#include "..\common\c_runtime.h"
#include "..\common\ntdefs.h"
#include "..\common\actctx.h"
#include "..\common\process_utils.h"
#include "..\common\payload_gate.h"

static BOOL create_recon_process(
    fnCreateProcessW createProcess,
    const WCHAR* targetPath,
    PROCESS_INFORMATION* pi)
{
    WCHAR* commandLine = phantom_build_quoted_command_line(targetPath);
    if (!commandLine) return FALSE;

    STARTUPINFOW startup;
    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    ZeroMemory(pi, sizeof(*pi));

    BOOL created = createProcess(
        targetPath, commandLine, NULL, NULL, FALSE,
        CREATE_SUSPENDED, NULL, NULL, &startup, pi);
    DWORD error = GetLastError();
    free(commandLine);
    if (!created)
        fprintf(stderr, "[ERROR] CreateProcessW failed for '%ls': %lu\n", targetPath, error);
    return created;
}

static BOOL recon_spawn(const WCHAR* targetPath)
{
    if (!PrintTargetImageAnalysis(targetPath, NULL)) return FALSE;

    HMODULE kernel32 = phantom_GetModuleHandleW(L"kernel32.dll");
    HMODULE ntdll = phantom_GetModuleHandleW(L"ntdll.dll");
    if (!kernel32 || !ntdll) return FALSE;

    fnCreateProcessW createProcess = (fnCreateProcessW)
        phantom_GetProcAddressA(kernel32, "CreateProcessW");
    fnResumeThread resumeThread = (fnResumeThread)
        phantom_GetProcAddressA(kernel32, "ResumeThread");
    fnNtReadVirtualMemory readMemory = (fnNtReadVirtualMemory)
        phantom_GetProcAddressA(ntdll, "NtReadVirtualMemory");
    fnNtQueryInformationProcess queryProcess = (fnNtQueryInformationProcess)
        phantom_GetProcAddressA(ntdll, "NtQueryInformationProcess");
    if (!createProcess || !resumeThread || !readMemory || !queryProcess) return FALSE;

    PROCESS_INFORMATION pi;
    if (!create_recon_process(createProcess, targetPath, &pi)) return FALSE;

    SIZE_T actCtxSize = 0;
    BYTE* blob = (BYTE*)CopyRemoteActCtxByHandle(
        queryProcess, readMemory, pi.hProcess, &actCtxSize);
    BOOL contextCopied = blob != NULL;
    if (blob) {
        ParseDllRedirections(blob, (ULONG)actCtxSize);
        HeapFree(GetProcessHeap(), 0, blob);
    }

    if (resumeThread(pi.hThread) != (DWORD)-1) {
        Sleep(200);
        PrintLoadedModulesForHandle(pi.hProcess, pi.dwProcessId);
    }

    TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return contextCopied;
}

static BOOL recon_runtime(const WCHAR* processName)
{
    HMODULE ntdll = phantom_GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return FALSE;

    fnNtQuerySystemInformation querySystem = (fnNtQuerySystemInformation)
        phantom_GetProcAddressA(ntdll, "NtQuerySystemInformation");
    fnNtOpenProcess openProcess = (fnNtOpenProcess)
        phantom_GetProcAddressA(ntdll, "NtOpenProcess");
    fnNtReadVirtualMemory readMemory = (fnNtReadVirtualMemory)
        phantom_GetProcAddressA(ntdll, "NtReadVirtualMemory");
    fnNtQueryInformationProcess queryProcess = (fnNtQueryInformationProcess)
        phantom_GetProcAddressA(ntdll, "NtQueryInformationProcess");
    if (!querySystem || !openProcess || !readMemory || !queryProcess) return FALSE;

    HANDLE process = GetProcessHandleByName(
        querySystem, openProcess, processName, 0,
        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION);
    if (!process) return FALSE;

    WCHAR* imagePath = NULL;
    BOOL result = FALSE;
    if (GetProcessImagePath(process, &imagePath)) {
        DWORD pid = GetProcessId(process);
        PrintTargetImageAnalysis(imagePath, NULL);
        PrintLoadedModulesForHandle(process, pid);

        SIZE_T actCtxSize = 0;
        BYTE* blob = (BYTE*)CopyRemoteActCtxByHandle(
            queryProcess, readMemory, process, &actCtxSize);
        if (blob) {
            ParseDllRedirections(blob, (ULONG)actCtxSize);
            HeapFree(GetProcessHeap(), 0, blob);
            result = TRUE;
        }
    }

    free(imagePath);
    CloseHandle(process);
    return result;
}

BOOL modeRecon(const WCHAR* submode, const WCHAR* target)
{
    if (!submode || !target) return FALSE;
    if (wcscmp(submode, L"spawn") == 0) return recon_spawn(target);
    if (wcscmp(submode, L"runtime") == 0) return recon_runtime(target);
    return FALSE;
}
