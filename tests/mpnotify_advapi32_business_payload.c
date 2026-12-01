#include <Windows.h>
#include <intrin.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define ACTCTX_PEB_OFFSET_X64 0x2F8u
#define MARKET_ENV L"PHANTOMCTX_BUSINESS_MARKER"
#define STOP_ENV L"PHANTOMCTX_BUSINESS_STOP"
#define ORIGINAL_MODULE_ENV L"PHANTOMCTX_ORIGINAL_MODULE"

#pragma comment(lib, "advapi32.lib")

static volatile LONG g_startwCalls = 0;
static volatile LONG g_businessStarted = 0;

static void pc_marker(const char* format, ...)
{
    WCHAR path[32768] = { 0 };
    char line[2048] = { 0 };

    DWORD length = GetEnvironmentVariableW(
        MARKET_ENV, path, (DWORD)(sizeof(path) / sizeof(path[0])));
    if (length == 0 || length >= sizeof(path) / sizeof(path[0])) return;

    va_list args;
    va_start(args, format);
    vsnprintf_s(line, sizeof(line), _TRUNCATE, format, args);
    va_end(args);

    HANDLE file = CreateFileW(
        path, FILE_APPEND_DATA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return;

    DWORD written = 0;
    WriteFile(file, line, (DWORD)strlen(line), &written, NULL);
    CloseHandle(file);
}

static const char* pc_protect_name(DWORD protect)
{
    switch (protect & 0xffu) {
    case PAGE_READONLY: return "PAGE_READONLY";
    case PAGE_READWRITE: return "PAGE_READWRITE";
    case PAGE_WRITECOPY: return "PAGE_WRITECOPY";
    case PAGE_EXECUTE_READ: return "PAGE_EXECUTE_READ";
    case PAGE_EXECUTE_READWRITE: return "PAGE_EXECUTE_READWRITE";
    default: return "OTHER";
    }
}

static void pc_record_module_path(const char* label, const WCHAR* moduleName)
{
    HMODULE module = GetModuleHandleW(moduleName);
    if (!module) {
        pc_marker("%s-module=missing\n", label);
        return;
    }

    WCHAR path[32768] = { 0 };
    DWORD length = GetModuleFileNameW(module, path,
                                      (DWORD)(sizeof(path) / sizeof(path[0])));
    if (length == 0 || length >= sizeof(path) / sizeof(path[0])) {
        pc_marker("%s-module=unreadable base=%p\n", label, (void*)module);
        return;
    }
    pc_marker("%s-module=%ls\n", label, path);
}

static void pc_record_forwarders(void)
{
    static const char* names[] = {
        "CredIsProtectedW",
        "RegOpenKeyExW",
        "CheckTokenMembership",
        "CredUnprotectW",
        "RegCloseKey",
        "RegQueryValueExW"
    };

    HMODULE proxy = GetModuleHandleW(L"advapi32.dll");
    if (!proxy) {
        pc_marker("forwarder-proxy=missing\n");
        return;
    }

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        FARPROC address = GetProcAddress(proxy, names[i]);
        pc_marker("forward-%s=%s address=%p\n",
                  names[i], address ? "resolved" : "missing",
                  (void*)address);
    }
}

static void pc_record_actctx_protection(void)
{
#if defined(_M_X64)
    PVOID peb = (PVOID)(ULONG_PTR)__readgsqword(0x60);
    if (!peb) {
        pc_marker("actctx-address=missing reason=no-peb\n");
        return;
    }

    PVOID actctx = *(PVOID*)((BYTE*)peb + ACTCTX_PEB_OFFSET_X64);
    if (!actctx) {
        pc_marker("actctx-address=missing reason=null\n");
        return;
    }

    MEMORY_BASIC_INFORMATION info;
    ZeroMemory(&info, sizeof(info));
    SIZE_T queried = VirtualQuery(actctx, &info, sizeof(info));
    if (queried != sizeof(info)) {
        pc_marker("actctx-address=%p query-error=%lu\n",
                  actctx, GetLastError());
        return;
    }

    pc_marker("actctx-address=%p actctx-state=0x%08lX "
              "actctx-protect=0x%08lX actctx-protect-name=%s\n",
              actctx, (unsigned long)info.State,
              (unsigned long)info.Protect, pc_protect_name(info.Protect));
#else
    pc_marker("actctx-protect=unsupported-architecture\n");
#endif
}

static BOOL pc_stop_requested(void)
{
    WCHAR path[32768] = { 0 };
    DWORD length = GetEnvironmentVariableW(
        STOP_ENV, path, (DWORD)(sizeof(path) / sizeof(path[0])));
    if (length == 0 || length >= sizeof(path) / sizeof(path[0])) return FALSE;
    return GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static BOOL pc_run_registry_business(void)
{
    HKEY key = NULL;
    WCHAR value[256] = { 0 };
    DWORD valueBytes = (DWORD)sizeof(value);
    DWORD valueType = 0;

    LONG status = RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
        0, KEY_READ, &key);
    if (status != ERROR_SUCCESS) {
        pc_marker("business-registry-open=failed status=0x%08lX\n",
                  (unsigned long)status);
        return FALSE;
    }
    pc_marker("business-registry-open=ok\n");

    status = RegQueryValueExW(
        key, L"CurrentBuildNumber", NULL, &valueType,
        (LPBYTE)value, &valueBytes);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || valueType != REG_SZ || valueBytes < sizeof(WCHAR)) {
        pc_marker("business-registry-query=failed status=0x%08lX type=%lu bytes=%lu\n",
                  (unsigned long)status, (unsigned long)valueType,
                  (unsigned long)valueBytes);
        return FALSE;
    }

    value[(sizeof(value) / sizeof(value[0])) - 1] = L'\0';
    pc_marker("business-registry-value=%ls\n", value);
    return TRUE;
}

static DWORD WINAPI pc_business_thread(LPVOID parameter)
{
    (void)parameter;
    pc_marker("business-thread-start=1\n");
    if (!pc_run_registry_business()) {
        pc_marker("business-job=registry-read-failed\n");
        ExitProcess(2);
    }

    pc_marker("business-job=registry-read-ok\n");
    pc_marker("business-ready=1\n");
    for (int heartbeat = 1; heartbeat <= 120; heartbeat++) {
        Sleep(500);
        pc_marker("business-heartbeat=%d\n", heartbeat);
        if (pc_stop_requested()) {
            pc_marker("business-stop=requested\n");
            pc_marker("business-cleanup=ok\n");
            Sleep(500);
            pc_marker("business-exit=0\n");
            ExitProcess(0);
        }
    }

    pc_marker("business-stop=timeout\n");
    pc_marker("business-cleanup=ok\n");
    ExitProcess(3);
}

static void pc_probe_proxy_runtime(void)
{
    pc_record_module_path("proxy", L"advapi32.dll");
    WCHAR originalModule[256] = { 0 };
    DWORD originalModuleLength = GetEnvironmentVariableW(
        ORIGINAL_MODULE_ENV, originalModule,
        (DWORD)(sizeof(originalModule) / sizeof(originalModule[0])));
    if (originalModuleLength > 0 &&
        originalModuleLength < sizeof(originalModule) / sizeof(originalModule[0])) {
        pc_record_module_path("original", originalModule);
    }
    else {
        pc_marker("original-module=unset\n");
    }
    pc_record_forwarders();
    pc_record_actctx_protection();
}

__declspec(dllexport) int __stdcall StartW(void)
{
    LONG call = InterlockedIncrement(&g_startwCalls);
    pc_marker("startw-call=%ld\n", call);
    if (call != 1) {
        pc_marker("startw-duplicate=1\n");
        return 2;
    }
    if (InterlockedCompareExchange(&g_businessStarted, 1, 0) != 0) {
        pc_marker("business-duplicate=1\n");
        return 3;
    }

    pc_probe_proxy_runtime();
    pc_marker("business-start=registry-read\n");
    HANDLE thread = CreateThread(NULL, 0, pc_business_thread, NULL, 0, NULL);
    if (!thread) {
        pc_marker("business-thread-start=failed error=%lu\n", GetLastError());
        return 4;
    }
    CloseHandle(thread);
    return 42;
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) pc_marker("dllmain-attach=1\n");
    return TRUE;
}

static void NTAPI pc_tls_callback_fn(PVOID module, DWORD reason, PVOID reserved)
{
    (void)module;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) pc_marker("tls-attach=1\n");
}

#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:pc_tls_callback")
#if defined(_M_X64)
#pragma const_seg(".CRT$XLB")
EXTERN_C const PIMAGE_TLS_CALLBACK pc_tls_callback = pc_tls_callback_fn;
#pragma const_seg()
#endif
