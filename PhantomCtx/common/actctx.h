#pragma once
#include <Windows.h>
#include "ntdefs.h"

#define ACTCTX_MAX_BLOB_SIZE (64u * 1024u * 1024u)

void* CopyRemoteActCtxByHandle(
    fnNtQueryInformationProcess pNtQueryInformationProcess,
    fnNtReadVirtualMemory pNtReadVirtualMemory,
    HANDLE hProcess,
    PSIZE_T actCtxSize
);

void ParseDllRedirections(
    const BYTE* blob,
    ULONG totalSize
);

BOOL ActCtxValidate(
    const BYTE* blob,
    ULONG totalSize
);

BOOL ActCtxHasDllRedirection(
    const BYTE* blob,
    ULONG totalSize
);

BOOL ActCtxGetRosterCount(
    const BYTE* blob,
    ULONG totalSize,
    ULONG* rosterCount
);

BOOL ActCtxValidateRosterIndex(
    const BYTE* blob,
    ULONG totalSize,
    ULONG rosterIndex
);

BOOL ActCtxContainsDllEntry(
    const BYTE* blob,
    ULONG totalSize,
    const WCHAR* dllName
);

BOOL PatchDllRedirectionEntry(
    BYTE**       blob,
    ULONG*       totalSize,
    ULONG        entryIdx,
    const WCHAR* redirectPath
);

BOOL AddDllRedirectionEntry(
    BYTE**       blob,
    ULONG*       totalSize,
    const WCHAR* dllName,
    const WCHAR* redirectPath
);

BOOL PatchOrAddDllRedirection(
    BYTE**       blob,
    ULONG*       totalSize,
    const WCHAR* dllName,
    const WCHAR* redirectPath
);

NTSTATUS HijackActCtx(
    fnNtReadVirtualMemory         pNtReadVirtualMemory,
    fnNtCreateSection             pNtCreateSection,
    fnNtMapViewOfSection          pNtMapViewOfSection,
    fnNtUnmapViewOfSection        pNtUnmapViewOfSection,
    fnNtQueryInformationProcess   pNtQueryInformationProcess,
    HANDLE                        hProcess,
    void*                         actCtxBlob,
    SIZE_T                        actCtxSize,
    BOOL*                         commitStarted
);
