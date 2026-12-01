#include <Windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#include "c_runtime.h"
#include "process_utils.h"
#include "ntdefs.h"

#ifndef STATUS_INFO_LENGTH_MISMATCH
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#endif

HANDLE GetProcessHandleByPid(fnNtOpenProcess pNtOpenProcess, DWORD pid, ACCESS_MASK desiredAccess) {
    if (!pNtOpenProcess || pid == 0) return NULL;

    HANDLE hProcess = NULL;
    OBJECT_ATTRIBUTES objPsAttr;
    CLIENT_ID clientId = {(HANDLE)(ULONG_PTR)pid, NULL};
    InitializeObjectAttributes(&objPsAttr, NULL, 0, NULL, NULL);

    NTSTATUS status = pNtOpenProcess(&hProcess, desiredAccess, &objPsAttr, &clientId);
    if (!NT_SUCCESS(status)) {
        printf("[ERROR] NtOpenProcess failed for PID %lu. Status: 0x%08lX\n",
               pid, (unsigned long)status);
        return NULL;
    }

    printf("[SUCCESS] Opened handle to PID %lu\n", pid);
    return hProcess;
}

HANDLE GetProcessHandleByName(
    fnNtQuerySystemInformation  pNtQuerySystemInformation,
    fnNtOpenProcess             pNtOpenProcess,
    const WCHAR*                targetName,
    DWORD                       targetPid,
    ACCESS_MASK                 desiredAccess
){
    if (!pNtQuerySystemInformation || !pNtOpenProcess) return NULL;
    if ((!targetName || !targetName[0]) && targetPid == 0) {
        printf("[ERROR] A target process name or PID is required.\n");
        return NULL;
    }

    ULONG bufferSize = 0;
    NTSTATUS status = pNtQuerySystemInformation(SystemProcessInformation, NULL, 0, &bufferSize);
    if (status != STATUS_INFO_LENGTH_MISMATCH || bufferSize == 0) {
        printf("[ERROR] NtQuerySystemInformation size query failed: 0x%08lX\n",
               (unsigned long)status);
        return NULL;
    }

    void* buffer = NULL;
    for (int attempt = 0; attempt < 4; attempt++) {
        buffer = malloc(bufferSize);
        if (!buffer) {
            printf("[ERROR] Failed to allocate process list buffer.\n");
            return NULL;
        }

        ULONG returnedSize = bufferSize;
        status = pNtQuerySystemInformation(SystemProcessInformation, buffer, bufferSize, &returnedSize);
        if (NT_SUCCESS(status)) break;

        free(buffer);
        buffer = NULL;
        if (status != STATUS_INFO_LENGTH_MISMATCH) {
            printf("[ERROR] NtQuerySystemInformation failed: 0x%08lX\n",
                   (unsigned long)status);
            return NULL;
        }
        bufferSize = returnedSize > bufferSize ? returnedSize : bufferSize * 2;
    }

    if (!buffer) {
        printf("[ERROR] Process list changed while enumerating it.\n");
        return NULL;
    }

    DWORD matchedPid = 0;
    ULONG matchCount = 0;
    size_t targetNameLen = (targetName && targetName[0]) ? wcslen(targetName) : 0;

    PSYSTEM_PROCESS_INFORMATION spi = (PSYSTEM_PROCESS_INFORMATION)buffer;
    for (;;) {
        DWORD pid = (DWORD)(ULONG_PTR)spi->UniqueProcessId;
        BOOL pidMatch = targetPid == 0 || pid == targetPid;
        BOOL nameMatch = targetNameLen == 0;

        if (!nameMatch && spi->ImageName.Buffer && spi->ImageName.Length > 0) {
            size_t nameLen = spi->ImageName.Length / sizeof(WCHAR);
            nameMatch = nameLen == targetNameLen &&
                        _wcsnicmp(spi->ImageName.Buffer, targetName, targetNameLen) == 0;
        }

        if (pidMatch && nameMatch) {
            if (matchCount == 0) matchedPid = pid;
            matchCount++;
            if (targetPid != 0) break;
        }

        if (spi->NextEntryOffset == 0) break;
        spi = (PSYSTEM_PROCESS_INFORMATION)((BYTE*)spi + spi->NextEntryOffset);
    }

    free(buffer);

    if (matchCount == 0) {
        if (targetPid != 0) {
            printf("[ERROR] No process found for PID %lu.\n", targetPid);
        } else {
            printf("[ERROR] No process found matching '%ls'.\n", targetName);
        }
        return NULL;
    }

    if (matchCount > 1) {
        printf("[ERROR] Multiple processes match '%ls'. Use --pid <PID> to disambiguate.\n",
               targetName);
        return NULL;
    }

    printf("[SUCCESS] Found PID %lu\n", matchedPid);
    return GetProcessHandleByPid(pNtOpenProcess, matchedPid, desiredAccess);
}

BOOL GetProcessImagePath(HANDLE hProcess, WCHAR** imagePath) {
    if (!hProcess || !imagePath) return FALSE;
    *imagePath = NULL;

    DWORD capacity = 32768;
    WCHAR* path = malloc((size_t)capacity * sizeof(WCHAR));
    if (!path) return FALSE;

    DWORD size = capacity;
    if (!QueryFullProcessImageNameW(hProcess, 0, path, &size)) {
        DWORD error = GetLastError();
        free(path);
        printf("[ERROR] QueryFullProcessImageNameW failed: %lu\n", error);
        return FALSE;
    }

    *imagePath = path;
    return TRUE;
}
