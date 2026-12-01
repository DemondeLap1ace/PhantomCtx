#include <Windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <wchar.h>
#include <pe_image.h>

#include "payload_gate.h"
#include "ntdefs.h"

typedef struct _PG_DELAY_IMPORT_DESCRIPTOR {
    DWORD Attributes;
    DWORD DllNameRVA;
    DWORD ModuleHandleRVA;
    DWORD ImportAddressTableRVA;
    DWORD ImportNameTableRVA;
    DWORD BoundImportAddressTableRVA;
    DWORD UnloadInformationTableRVA;
    DWORD TimeDateStamp;
} PG_DELAY_IMPORT_DESCRIPTOR;

typedef struct _PG_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    PVOID SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
} PG_PEB_LDR_DATA;

typedef struct _PG_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} PG_LDR_DATA_TABLE_ENTRY;

#define PG_PEB_LDR_OFFSET_X64 0x18u

static BOOL pg_range_ok(SIZE_T total, SIZE_T offset, SIZE_T length)
{
    return offset <= total && length <= total - offset;
}

static BOOL pg_add_size(SIZE_T a, SIZE_T b, SIZE_T* result)
{
    if (a > (SIZE_T)-1 - b) return FALSE;
    *result = a + b;
    return TRUE;
}

static BOOL pg_mul_size(SIZE_T a, SIZE_T b, SIZE_T* result)
{
    if (a != 0 && b > (SIZE_T)-1 / a) return FALSE;
    *result = a * b;
    return TRUE;
}

static const IMAGE_NT_HEADERS64* pg_nt_headers(const PG_MAPPED_FILE* file)
{
    if (!file || !file->base || file->size < sizeof(IMAGE_DOS_HEADER))
        return NULL;

    const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)file->base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0)
        return NULL;

    SIZE_T ntOffset = (SIZE_T)dos->e_lfanew;
    if (!pg_range_ok(file->size, ntOffset, sizeof(IMAGE_NT_HEADERS64)))
        return NULL;

    const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(file->base + ntOffset);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return NULL;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return NULL;
    return nt;
}

static BOOL pg_rva_to_offset(const PG_MAPPED_FILE* file, DWORD rva, DWORD* offset)
{
    const IMAGE_NT_HEADERS64* nt = pg_nt_headers(file);
    if (!nt || !offset) return FALSE;

    if (rva < nt->OptionalHeader.SizeOfHeaders) {
        if (!pg_range_ok(file->size, rva, 1)) return FALSE;
        *offset = rva;
        return TRUE;
    }

    WORD sectionCount = nt->FileHeader.NumberOfSections;
    if (sectionCount == 0 || sectionCount > 96) return FALSE;

    SIZE_T sectionTableOffset = (BYTE*)&nt->OptionalHeader -
                                (BYTE*)file->base +
                                nt->FileHeader.SizeOfOptionalHeader;
    SIZE_T sectionsBytes = 0;
    if (!pg_mul_size(sectionCount, sizeof(IMAGE_SECTION_HEADER), &sectionsBytes) ||
        !pg_range_ok(file->size, sectionTableOffset, sectionsBytes))
        return FALSE;

    const IMAGE_SECTION_HEADER* sections =
        (const IMAGE_SECTION_HEADER*)(file->base + sectionTableOffset);

    for (WORD i = 0; i < sectionCount; i++) {
        ULONGLONG start = sections[i].VirtualAddress;
        ULONGLONG span = sections[i].Misc.VirtualSize;
        if (span < sections[i].SizeOfRawData) span = sections[i].SizeOfRawData;
        ULONGLONG end = start + span;
        if ((ULONGLONG)rva < start || (ULONGLONG)rva >= end) continue;

        ULONGLONG delta = (ULONGLONG)rva - start;
        if (delta >= sections[i].SizeOfRawData) return FALSE;

        ULONGLONG fileOffset = (ULONGLONG)sections[i].PointerToRawData + delta;
        if (fileOffset > file->size || fileOffset > MAXDWORD) return FALSE;
        *offset = (DWORD)fileOffset;
        return TRUE;
    }

    return FALSE;
}

static BOOL pg_read_ascii(const PG_MAPPED_FILE* file, DWORD rva, char* out, SIZE_T capacity)
{
    DWORD offset = 0;
    if (!out || capacity == 0 || !pg_rva_to_offset(file, rva, &offset)) return FALSE;

    SIZE_T available = file->size - offset;
    SIZE_T limit = capacity - 1;
    if (available < limit) limit = available;

    const char* text = (const char*)file->base + offset;
    for (SIZE_T i = 0; i < limit; i++) {
        out[i] = text[i];
        if (text[i] == '\0') return TRUE;
    }
    out[limit] = '\0';
    return FALSE;
}

static WCHAR* pg_ascii_to_wide_dup(const char* text)
{
    if (!text) return NULL;
    SIZE_T length = strlen(text);
    WCHAR* result = (WCHAR*)malloc((length + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    for (SIZE_T i = 0; i < length; i++)
        result[i] = (WCHAR)(unsigned char)text[i];
    result[length] = L'\0';
    return result;
}

const WCHAR* pg_basename(const WCHAR* path)
{
    const WCHAR* base = path;
    if (!path) return L"";
    for (const WCHAR* p = path; *p; p++) {
        if (*p == L'\\' || *p == L'/') base = p + 1;
    }
    return base;
}

BOOL pg_names_equal(const WCHAR* a, const WCHAR* b)
{
    return a && b && _wcsicmp(a, b) == 0;
}

static BOOL pg_import_dll_add(PG_IMAGE_INFO* image, const WCHAR* name, BOOL delay, PG_IMPORT_DLL** added)
{
    if (!image || !name || !name[0]) return FALSE;

    for (SIZE_T i = 0; i < image->importCount; i++) {
        PG_IMPORT_DLL* existing = &image->imports[i];
        if (existing->delay == delay && pg_names_equal(existing->name, name)) {
            if (added) *added = existing;
            return TRUE;
        }
    }

    if (image->importCount == image->importCapacity) {
        SIZE_T newCapacity = image->importCapacity ? image->importCapacity * 2 : 16;
        PG_IMPORT_DLL* resized =
            (PG_IMPORT_DLL*)_recalloc(image->imports, newCapacity, sizeof(PG_IMPORT_DLL));
        if (!resized) return FALSE;
        image->imports = resized;
        image->importCapacity = newCapacity;
    }

    WCHAR* copiedName = _wcsdup(name);
    if (!copiedName) return FALSE;

    PG_IMPORT_DLL* entry = &image->imports[image->importCount++];
    ZeroMemory(entry, sizeof(*entry));
    entry->name = copiedName;
    entry->delay = delay;
    if (added) *added = entry;
    return TRUE;
}

static BOOL pg_import_function_add(PG_IMPORT_DLL* dll, const WCHAR* name, WORD ordinal, BOOL byOrdinal)
{
    if (!dll) return FALSE;

    for (SIZE_T i = 0; i < dll->functionCount; i++) {
        PG_IMPORT* existing = &dll->functions[i];
        if (existing->byOrdinal != byOrdinal) continue;
        if (byOrdinal && existing->ordinal == ordinal) return TRUE;
        if (!byOrdinal && pg_names_equal(existing->name, name)) return TRUE;
    }

    if (dll->functionCount == dll->functionCapacity) {
        SIZE_T newCapacity = dll->functionCapacity ? dll->functionCapacity * 2 : 16;
        PG_IMPORT* resized =
            (PG_IMPORT*)_recalloc(dll->functions, newCapacity, sizeof(PG_IMPORT));
        if (!resized) return FALSE;
        dll->functions = resized;
        dll->functionCapacity = newCapacity;
    }

    PG_IMPORT* imported = &dll->functions[dll->functionCount++];
    ZeroMemory(imported, sizeof(*imported));
    imported->byOrdinal = byOrdinal;
    imported->ordinal = ordinal;
    if (!byOrdinal) {
        imported->name = _wcsdup(name);
        if (!imported->name) {
            dll->functionCount--;
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL pg_is_load_library(const WCHAR* name)
{
    return pg_names_equal(name, L"LoadLibraryA") ||
           pg_names_equal(name, L"LoadLibraryW") ||
           pg_names_equal(name, L"LoadLibraryExA") ||
           pg_names_equal(name, L"LoadLibraryExW") ||
           pg_names_equal(name, L"LdrLoadDll");
}

static BOOL pg_is_get_proc_address(const WCHAR* name)
{
    return pg_names_equal(name, L"GetProcAddress") ||
           pg_names_equal(name, L"LdrGetProcedureAddress");
}

static BOOL pg_parse_thunks(
    const PG_MAPPED_FILE* file,
    const IMAGE_NT_HEADERS64* nt,
    DWORD thunkRva,
    BOOL entriesAreVa,
    PG_IMPORT_DLL* dll,
    PG_IMAGE_INFO* image
)
{
    if (!file || !nt || !dll || !image || thunkRva == 0) return TRUE;

    DWORD offset = 0;
    if (!pg_rva_to_offset(file, thunkRva, &offset)) return FALSE;

    const ULONGLONG preferredBase = nt->OptionalHeader.ImageBase;
    const ULONGLONG countLimit = 1024ULL * 1024ULL;

    for (ULONGLONG i = 0; i < countLimit; i++) {
        SIZE_T thunkOffset = 0;
        SIZE_T deltaBytes = 0;
        if (!pg_mul_size((SIZE_T)i, sizeof(ULONG_PTR), &deltaBytes) ||
            !pg_add_size(offset, deltaBytes, &thunkOffset) ||
            !pg_range_ok(file->size, thunkOffset, sizeof(ULONG_PTR)))
            return FALSE;

        ULONG_PTR thunk = *(const ULONG_PTR*)(file->base + thunkOffset);
        if (thunk == 0) return TRUE;

        if (IMAGE_SNAP_BY_ORDINAL(thunk)) {
            if (!pg_import_function_add(dll, NULL, (WORD)IMAGE_ORDINAL(thunk), TRUE))
                return FALSE;
            continue;
        }

        ULONGLONG nameRva64 = (ULONGLONG)thunk;
        if (entriesAreVa) {
            if (nameRva64 < preferredBase) return FALSE;
            nameRva64 -= preferredBase;
        }
        if (nameRva64 > MAXDWORD) return FALSE;

        DWORD nameOffset = 0;
        if (!pg_rva_to_offset(file, (DWORD)nameRva64, &nameOffset) ||
            !pg_range_ok(file->size, nameOffset, sizeof(WORD)))
            return FALSE;

        const char* importName = (const char*)file->base + nameOffset + sizeof(WORD);
        SIZE_T remaining = file->size - nameOffset - sizeof(WORD);
        SIZE_T length = 0;
        while (length < remaining && importName[length] != '\0' && length < 4096) length++;
        if (length == 0 || length >= remaining || length >= 4096) return FALSE;

        WCHAR* wideName = pg_ascii_to_wide_dup(importName);
        if (!wideName) return FALSE;
        if (pg_is_load_library(wideName)) image->importsLoadLibrary = TRUE;
        if (pg_is_get_proc_address(wideName)) image->importsGetProcAddress = TRUE;

        BOOL imported = pg_import_function_add(dll, wideName, 0, FALSE);
        free(wideName);
        if (!imported) return FALSE;
    }

    fprintf(stderr, "[ERROR] Import thunk count exceeded the safety limit.\n");
    return FALSE;
}

static BOOL pg_parse_imports(const PG_MAPPED_FILE* file, const IMAGE_NT_HEADERS64* nt, PG_IMAGE_INFO* image)
{
    const IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) return TRUE;

    DWORD tableOffset = 0;
    if (!pg_rva_to_offset(file, directory->VirtualAddress, &tableOffset)) return FALSE;

    for (SIZE_T i = 0; i < 4096; i++) {
        SIZE_T descriptorOffset = 0;
        SIZE_T delta = 0;
        if (!pg_mul_size(i, sizeof(IMAGE_IMPORT_DESCRIPTOR), &delta) ||
            !pg_add_size(tableOffset, delta, &descriptorOffset) ||
            !pg_range_ok(file->size, descriptorOffset, sizeof(IMAGE_IMPORT_DESCRIPTOR)))
            return FALSE;

        const IMAGE_IMPORT_DESCRIPTOR* descriptor =
            (const IMAGE_IMPORT_DESCRIPTOR*)(file->base + descriptorOffset);
        if (descriptor->Name == 0 && descriptor->FirstThunk == 0 &&
            descriptor->OriginalFirstThunk == 0)
            return TRUE;

        char moduleName[512] = { 0 };
        if (!pg_read_ascii(file, descriptor->Name, moduleName, sizeof(moduleName)))
            return FALSE;
        WCHAR* wideModuleName = pg_ascii_to_wide_dup(moduleName);
        if (!wideModuleName) return FALSE;

        PG_IMPORT_DLL* dll = NULL;
        BOOL added = pg_import_dll_add(image, wideModuleName, FALSE, &dll);
        free(wideModuleName);
        if (!added) return FALSE;

        DWORD nameThunk = descriptor->OriginalFirstThunk ? descriptor->OriginalFirstThunk
                                                        : descriptor->FirstThunk;
        if (!pg_parse_thunks(file, nt, nameThunk, FALSE, dll, image)) return FALSE;
    }

    fprintf(stderr, "[ERROR] Import descriptor count exceeded the safety limit.\n");
    return FALSE;
}

static BOOL pg_delay_field_to_rva(DWORD value, BOOL rvaBased, ULONGLONG imageBase, DWORD* rva)
{
    if (!rva) return FALSE;
    if (rvaBased) {
        *rva = value;
        return TRUE;
    }
    if ((ULONGLONG)value < imageBase) return FALSE;
    ULONGLONG converted = (ULONGLONG)value - imageBase;
    if (converted > MAXDWORD) return FALSE;
    *rva = (DWORD)converted;
    return TRUE;
}

static BOOL pg_parse_delay_imports(
    const PG_MAPPED_FILE* file,
    const IMAGE_NT_HEADERS64* nt,
    PG_IMAGE_INFO* image
)
{
    const IMAGE_DATA_DIRECTORY* directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (directory->VirtualAddress == 0 || directory->Size == 0) return TRUE;

    DWORD tableOffset = 0;
    if (!pg_rva_to_offset(file, directory->VirtualAddress, &tableOffset)) return FALSE;

    for (SIZE_T i = 0; i < 4096; i++) {
        SIZE_T descriptorOffset = 0;
        SIZE_T delta = 0;
        if (!pg_mul_size(i, sizeof(PG_DELAY_IMPORT_DESCRIPTOR), &delta) ||
            !pg_add_size(tableOffset, delta, &descriptorOffset) ||
            !pg_range_ok(file->size, descriptorOffset, sizeof(PG_DELAY_IMPORT_DESCRIPTOR)))
            return FALSE;

        const PG_DELAY_IMPORT_DESCRIPTOR* descriptor =
            (const PG_DELAY_IMPORT_DESCRIPTOR*)(file->base + descriptorOffset);
        if (descriptor->DllNameRVA == 0 && descriptor->ImportNameTableRVA == 0)
            return TRUE;

        BOOL rvaBased = (descriptor->Attributes & 1u) != 0;
        DWORD nameRva = 0;
        if (!pg_delay_field_to_rva(descriptor->DllNameRVA, rvaBased,
                                   nt->OptionalHeader.ImageBase, &nameRva))
            return FALSE;

        char moduleName[512] = { 0 };
        if (!pg_read_ascii(file, nameRva, moduleName, sizeof(moduleName)))
            return FALSE;
        WCHAR* wideModuleName = pg_ascii_to_wide_dup(moduleName);
        if (!wideModuleName) return FALSE;

        PG_IMPORT_DLL* dll = NULL;
        BOOL added = pg_import_dll_add(image, wideModuleName, TRUE, &dll);
        free(wideModuleName);
        if (!added) return FALSE;

        DWORD nameTableRva = 0;
        if (!pg_delay_field_to_rva(descriptor->ImportNameTableRVA, rvaBased,
                                   nt->OptionalHeader.ImageBase, &nameTableRva))
            return FALSE;
        if (!pg_parse_thunks(file, nt, nameTableRva, !rvaBased, dll, image))
            return FALSE;
    }

    fprintf(stderr, "[ERROR] Delay-import descriptor count exceeded the safety limit.\n");
    return FALSE;
}

BOOL pg_load_image(const WCHAR* path, PG_MAPPED_FILE* file, const IMAGE_NT_HEADERS64** nt)
{
    if (!path || !file || !nt) return FALSE;
    ZeroMemory(file, sizeof(*file));
    *nt = NULL;

    file->file = CreateFileW(path, GENERIC_READ,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file->file == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "[ERROR] Cannot open image '%ls': %lu\n", path, GetLastError());
        file->file = NULL;
        return FALSE;
    }

    LARGE_INTEGER fileSize = { 0 };
    if (!GetFileSizeEx(file->file, &fileSize) || fileSize.QuadPart <= 0 ||
        (ULONGLONG)fileSize.QuadPart > (ULONGLONG)(SIZE_T)-1) {
        fprintf(stderr, "[ERROR] Cannot determine a safe size for image '%ls'.\n", path);
        goto fail;
    }
    file->size = (SIZE_T)fileSize.QuadPart;

    file->mapping = CreateFileMappingW(file->file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!file->mapping) {
        fprintf(stderr, "[ERROR] CreateFileMappingW failed for '%ls': %lu\n", path, GetLastError());
        goto fail;
    }

    file->base = (const BYTE*)MapViewOfFile(file->mapping, FILE_MAP_READ, 0, 0, 0);
    if (!file->base) {
        fprintf(stderr, "[ERROR] MapViewOfFile failed for '%ls': %lu\n", path, GetLastError());
        goto fail;
    }

    *nt = pg_nt_headers(file);
    if (!*nt) {
        fprintf(stderr, "[ERROR] '%ls' is not a native x64 PE image.\n", path);
        goto fail;
    }
    return TRUE;

fail:
    if (file->base) UnmapViewOfFile(file->base);
    if (file->mapping) CloseHandle(file->mapping);
    if (file->file) CloseHandle(file->file);
    ZeroMemory(file, sizeof(*file));
    return FALSE;
}

void pg_unload_image(PG_MAPPED_FILE* file)
{
    if (!file) return;
    if (file->base) UnmapViewOfFile(file->base);
    if (file->mapping) CloseHandle(file->mapping);
    if (file->file) CloseHandle(file->file);
    ZeroMemory(file, sizeof(*file));
}

#pragma warning(push)
#pragma warning(disable:6001)
void pg_free_image_info(PG_IMAGE_INFO* image)
{
    if (!image) return;
    for (SIZE_T i = 0; i < image->importCount; i++) {
        PG_IMPORT_DLL* dll = &image->imports[i];
        for (SIZE_T j = 0; j < dll->functionCount; j++) free(dll->functions[j].name);
        free(dll->functions);
        free(dll->name);
    }
    free(image->imports);
    ZeroMemory(image, sizeof(*image));
}
#pragma warning(pop)

BOOL pg_parse_target(const WCHAR* path, PG_MAPPED_FILE* mapped,
                            const IMAGE_NT_HEADERS64** nt, PG_IMAGE_INFO* image)
{
    if (!pg_load_image(path, mapped, nt)) return FALSE;
    if (!pg_parse_imports(mapped, *nt, image) ||
        !pg_parse_delay_imports(mapped, *nt, image)) {
        pg_free_image_info(image);
        pg_unload_image(mapped);
        return FALSE;
    }
    return TRUE;
}

static BOOL pg_validate_export_arrays(const PG_MAPPED_FILE* file,
                                      const IMAGE_EXPORT_DIRECTORY* directory,
                                      DWORD* functionsOffset,
                                      DWORD* namesOffset,
                                      DWORD* ordinalsOffset)
{
    if (directory->NumberOfFunctions > 1024u * 1024u ||
        directory->NumberOfNames > 1024u * 1024u)
        return FALSE;

    SIZE_T functionBytes = 0;
    SIZE_T nameBytes = 0;
    SIZE_T ordinalBytes = 0;
    if (!pg_mul_size(directory->NumberOfFunctions, sizeof(DWORD), &functionBytes) ||
        !pg_mul_size(directory->NumberOfNames, sizeof(DWORD), &nameBytes) ||
        !pg_mul_size(directory->NumberOfNames, sizeof(WORD), &ordinalBytes))
        return FALSE;

    if (!pg_rva_to_offset(file, directory->AddressOfFunctions, functionsOffset) ||
        !pg_range_ok(file->size, *functionsOffset, functionBytes) ||
        !pg_rva_to_offset(file, directory->AddressOfNames, namesOffset) ||
        !pg_range_ok(file->size, *namesOffset, nameBytes) ||
        !pg_rva_to_offset(file, directory->AddressOfNameOrdinals, ordinalsOffset) ||
        !pg_range_ok(file->size, *ordinalsOffset, ordinalBytes))
        return FALSE;

    return TRUE;
}

static BOOL pg_export_add(PG_EXPORTS* exports, const WCHAR* name,
                          const WCHAR* forwarderTarget, DWORD ordinal,
                          DWORD rva, BOOL forwarder)
{
    if (exports->namedCount == exports->namedCapacity) {
        SIZE_T newCapacity = exports->namedCapacity ? exports->namedCapacity * 2 : 32;
        PG_EXPORT* resized =
            (PG_EXPORT*)_recalloc(exports->named, newCapacity, sizeof(PG_EXPORT));
        if (!resized) return FALSE;
        exports->named = resized;
        exports->namedCapacity = newCapacity;
    }

    PG_EXPORT* entry = &exports->named[exports->namedCount++];
    ZeroMemory(entry, sizeof(*entry));
    entry->name = _wcsdup(name);
    if (!entry->name) {
        exports->namedCount--;
        return FALSE;
    }
    if (forwarderTarget) {
        entry->forwarderTarget = _wcsdup(forwarderTarget);
        if (!entry->forwarderTarget) {
            free(entry->name);
            exports->namedCount--;
            return FALSE;
        }
    }
    entry->ordinal = ordinal;
    entry->rva = rva;
    entry->forwarder = forwarder;
    return TRUE;
}

BOOL pg_parse_exports(const PG_MAPPED_FILE* file,
                             const IMAGE_NT_HEADERS64* nt,
                             PG_EXPORTS* exports)
{
    const IMAGE_DATA_DIRECTORY* exportDirectory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exportDirectory->VirtualAddress == 0 ||
        exportDirectory->Size < sizeof(IMAGE_EXPORT_DIRECTORY))
        return FALSE;

    DWORD directoryOffset = 0;
    if (!pg_rva_to_offset(file, exportDirectory->VirtualAddress, &directoryOffset) ||
        !pg_range_ok(file->size, directoryOffset, sizeof(IMAGE_EXPORT_DIRECTORY)))
        return FALSE;

    const IMAGE_EXPORT_DIRECTORY* directory =
        (const IMAGE_EXPORT_DIRECTORY*)(file->base + directoryOffset);
    DWORD functionsOffset = 0, namesOffset = 0, ordinalsOffset = 0;
    if (!pg_validate_export_arrays(file, directory,
                                   &functionsOffset, &namesOffset, &ordinalsOffset))
        return FALSE;

    exports->functionCount = directory->NumberOfFunctions;
    exports->ordinalBase = directory->Base;
    exports->directoryRva = exportDirectory->VirtualAddress;
    exports->directorySize = exportDirectory->Size;

    SIZE_T functionBytes = (SIZE_T)directory->NumberOfFunctions * sizeof(DWORD);
    exports->functionRvas = (DWORD*)calloc(directory->NumberOfFunctions, sizeof(DWORD));
    if (!exports->functionRvas) return FALSE;
    memcpy(exports->functionRvas, file->base + functionsOffset, functionBytes);

    const DWORD* nameRvas = (const DWORD*)(file->base + namesOffset);
    const WORD* nameOrdinals = (const WORD*)(file->base + ordinalsOffset);

    for (DWORD i = 0; i < directory->NumberOfNames; i++) {
        WORD functionIndex = nameOrdinals[i];
        if (functionIndex >= directory->NumberOfFunctions) return FALSE;
        DWORD functionRva = exports->functionRvas[functionIndex];
        if (functionRva == 0) continue;

        char exportName[1024] = { 0 };
        if (!pg_read_ascii(file, nameRvas[i], exportName, sizeof(exportName)))
            return FALSE;
        WCHAR* wideName = pg_ascii_to_wide_dup(exportName);
        if (!wideName) return FALSE;

        BOOL forwarder = functionRva >= exports->directoryRva &&
                         functionRva - exports->directoryRva < exports->directorySize;
        WCHAR* forwarderTarget = NULL;
        if (forwarder) {
            char targetText[2048] = { 0 };
            if (!pg_read_ascii(file, functionRva, targetText, sizeof(targetText))) {
                free(wideName);
                return FALSE;
            }
            forwarderTarget = pg_ascii_to_wide_dup(targetText);
            if (!forwarderTarget) {
                free(wideName);
                return FALSE;
            }
        }

        BOOL added = pg_export_add(exports, wideName, forwarderTarget,
                                   exports->ordinalBase + functionIndex,
                                   functionRva, forwarder);
        free(forwarderTarget);
        free(wideName);
        if (!added) return FALSE;
    }

    return TRUE;
}

#pragma warning(push)
#pragma warning(disable:6001)
void pg_free_exports(PG_EXPORTS* exports)
{
    if (!exports) return;
    for (SIZE_T i = 0; i < exports->namedCount; i++) {
        free(exports->named[i].name);
        free(exports->named[i].forwarderTarget);
    }
    free(exports->named);
    free(exports->functionRvas);
    ZeroMemory(exports, sizeof(*exports));
}
#pragma warning(pop)

const PG_EXPORT* pg_find_named_export(const PG_EXPORTS* exports, const WCHAR* name)
{
    for (SIZE_T i = 0; i < exports->namedCount; i++) {
        if (wcscmp(exports->named[i].name, name) == 0)
            return &exports->named[i];
    }
    return NULL;
}

BOOL pg_get_ordinal_export(const PG_EXPORTS* exports, WORD ordinal,
                                  DWORD* rva, BOOL* forwarder)
{
    if (ordinal < exports->ordinalBase) return FALSE;
    DWORD index = (DWORD)ordinal - exports->ordinalBase;
    if (index >= exports->functionCount || exports->functionRvas[index] == 0) return FALSE;

    DWORD exportRva = exports->functionRvas[index];
    if (rva) *rva = exportRva;
    if (forwarder) {
        *forwarder = exportRva >= exports->directoryRva &&
                     exportRva - exports->directoryRva < exports->directorySize;
    }
    return TRUE;
}

BOOL pg_get_ordinal_forwarder_target(const PG_MAPPED_FILE* file,
                                     const PG_EXPORTS* exports, WORD ordinal,
                                     WCHAR** target)
{
    if (!file || !exports || !target) return FALSE;
    *target = NULL;
    if (ordinal < exports->ordinalBase) return FALSE;
    DWORD index = (DWORD)ordinal - exports->ordinalBase;
    if (index >= exports->functionCount || exports->functionRvas[index] == 0)
        return FALSE;

    DWORD exportRva = exports->functionRvas[index];
    if (exportRva < exports->directoryRva ||
        exportRva - exports->directoryRva >= exports->directorySize)
        return FALSE;

    char text[2048] = { 0 };
    if (!pg_read_ascii(file, exportRva, text, sizeof(text))) return FALSE;
    *target = pg_ascii_to_wide_dup(text);
    return *target != NULL;
}

static void pg_print_imports(const PG_IMAGE_INFO* image)
{
    SIZE_T functionTotal = 0;
    for (SIZE_T i = 0; i < image->importCount; i++)
        functionTotal += image->imports[i].functionCount;

    printf("[GATE] Static/delay import DLLs: %zu, imported functions: %zu\n",
           image->importCount, functionTotal);
    for (SIZE_T i = 0; i < image->importCount; i++) {
        const PG_IMPORT_DLL* dll = &image->imports[i];
        printf("[GATE]   %s %ls (%zu imports)\n",
               dll->delay ? "delay" : "static", dll->name, dll->functionCount);
        for (SIZE_T j = 0; j < dll->functionCount; j++) {
            const PG_IMPORT* function = &dll->functions[j];
            if (function->byOrdinal)
                printf("[GATE]     #%u\n", function->ordinal);
            else
                printf("[GATE]     %ls\n", function->name);
        }
    }
    printf("[GATE] Dynamic loader imports: LoadLibrary=%s GetProcAddress=%s\n",
           image->importsLoadLibrary ? "yes" : "no",
           image->importsGetProcAddress ? "yes" : "no");
}

BOOL PrintTargetImageAnalysis(const WCHAR* targetPath, const WCHAR* replacedDll)
{
    PG_MAPPED_FILE mapped;
    const IMAGE_NT_HEADERS64* nt = NULL;
    PG_IMAGE_INFO image = { 0 };

    printf("\n[GATE] Target image: %ls\n", targetPath);
    if (!pg_parse_target(targetPath, &mapped, &nt, &image)) return FALSE;
    pg_print_imports(&image);

    if (replacedDll && replacedDll[0]) {
        const WCHAR* wanted = pg_basename(replacedDll);
        SIZE_T matchingDlls = 0;
        SIZE_T matchingFunctions = 0;
        for (SIZE_T i = 0; i < image.importCount; i++) {
            if (!pg_names_equal(pg_basename(image.imports[i].name), wanted)) continue;
            matchingDlls++;
            matchingFunctions += image.imports[i].functionCount;
        }
        printf("[GATE] Static/delay IAT edges for %ls: DLLs=%zu functions=%zu\n",
               wanted, matchingDlls, matchingFunctions);
    }

    pg_free_image_info(&image);
    pg_unload_image(&mapped);
    return TRUE;
}

static BOOL pg_required_import_satisfied(const PG_IMPORT* required,
                                         const PG_EXPORTS* payloadExports,
                                         BOOL* forwarded)
{
    if (!required || !payloadExports || !forwarded) return FALSE;
    *forwarded = FALSE;

    if (required->byOrdinal) {
        DWORD rva = 0;
        BOOL isForwarder = FALSE;
        if (!pg_get_ordinal_export(payloadExports, required->ordinal, &rva, &isForwarder))
            return FALSE;
        *forwarded = isForwarder;
        return TRUE;
    }

    const PG_EXPORT* found = pg_find_named_export(payloadExports, required->name);
    if (!found) return FALSE;
    *forwarded = found->forwarder;
    return TRUE;
}

BOOL PayloadGateCheck(const WCHAR* targetPath, const WCHAR* replacedDll, const WCHAR* payloadPath)
{
    if (!targetPath || !targetPath[0] || !replacedDll || !replacedDll[0] ||
        !payloadPath || !payloadPath[0]) {
        fprintf(stderr, "[GATE] REFUSED: target, replaced DLL, and payload paths are required.\n");
        return FALSE;
    }

    PG_MAPPED_FILE targetFile;
    const IMAGE_NT_HEADERS64* targetNt = NULL;
    PG_IMAGE_INFO target = { 0 };

    printf("\n[GATE] Loadability gate for %ls\n", payloadPath);
    printf("[GATE] Target image: %ls\n", targetPath);
    if (!pg_parse_target(targetPath, &targetFile, &targetNt, &target)) {
        fprintf(stderr, "[GATE] REFUSED: target image could not be parsed as native x64 PE.\n");
        return FALSE;
    }
    pg_print_imports(&target);

    PG_MAPPED_FILE payloadFile;
    const IMAGE_NT_HEADERS64* payloadNt = NULL;
    PG_EXPORTS payloadExports = { 0 };
    if (!pg_load_image(payloadPath, &payloadFile, &payloadNt)) {
        fprintf(stderr, "[GATE] REFUSED: payload image could not be parsed as native x64 PE.\n");
        pg_free_image_info(&target);
        pg_unload_image(&targetFile);
        return FALSE;
    }
    if (!(payloadNt->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
        fprintf(stderr, "[GATE] REFUSED: payload is not marked as a DLL.\n");
        pg_unload_image(&payloadFile);
        pg_free_image_info(&target);
        pg_unload_image(&targetFile);
        return FALSE;
    }
    if (!pg_parse_exports(&payloadFile, payloadNt, &payloadExports)) {
        fprintf(stderr, "[GATE] REFUSED: payload export directory is missing or malformed.\n");
        pg_unload_image(&payloadFile);
        pg_free_image_info(&target);
        pg_unload_image(&targetFile);
        return FALSE;
    }

    printf("[GATE] Payload exports: named=%zu functions=%lu\n",
           payloadExports.namedCount, payloadExports.functionCount);

    const WCHAR* wanted = pg_basename(replacedDll);
    SIZE_T matchedDlls = 0;
    SIZE_T requiredCount = 0;
    SIZE_T missingCount = 0;
    SIZE_T directExportCount = 0;

    for (SIZE_T i = 0; i < target.importCount; i++) {
        const PG_IMPORT_DLL* dll = &target.imports[i];
        if (!pg_names_equal(pg_basename(dll->name), wanted)) continue;
        matchedDlls++;

        for (SIZE_T j = 0; j < dll->functionCount; j++) {
            const PG_IMPORT* required = &dll->functions[j];
            BOOL forwarded = FALSE;
            requiredCount++;

            if (!pg_required_import_satisfied(required, &payloadExports, &forwarded)) {
                missingCount++;
                if (required->byOrdinal)
                    printf("[GATE]   MISSING export: #%u\n", required->ordinal);
                else
                    printf("[GATE]   MISSING export: %ls\n", required->name);
            } else if (!forwarded) {
                directExportCount++;
                if (required->byOrdinal)
                    printf("[GATE]   NON-PROXY export: #%u\n", required->ordinal);
                else
                    printf("[GATE]   NON-PROXY export: %ls\n", required->name);
            }
        }
    }

    BOOL pass = FALSE;
    if (matchedDlls > 0) {
        printf("[GATE] IAT mode: matched DLLs=%zu required exports=%zu\n",
               matchedDlls, requiredCount);
        if (missingCount > 0) {
            fprintf(stderr,
                    "[GATE] REFUSED: payload is missing %zu required export(s); target loading would fail.\n",
                    missingCount);
        } else if (directExportCount > 0) {
            fprintf(stderr,
                    "[GATE] REFUSED: IAT replacement requires a target-specific forwarding proxy; "
                    "%zu required export(s) resolve to payload code.\n",
                    directExportCount);
        } else {
            printf("[GATE] PASS: forwarding proxy covers all declared IAT/delay imports of %ls.\n", wanted);
            pass = TRUE;
        }
    } else if (target.importsLoadLibrary && !target.importsGetProcAddress) {
        printf("[GATE] PASS (static): no declared IAT/delay edge for %ls; "
               "LoadLibrary-only target can self-execute the payload.\n", wanted);
        printf("[GATE] WARNING: runtime load behavior must still confirm that %ls is loaded.\n",
               payloadPath);
        pass = TRUE;
    } else if (target.importsLoadLibrary) {
        fprintf(stderr,
                "[GATE] REFUSED: target imports both LoadLibrary and GetProcAddress; "
                "static analysis cannot prove that payload exports are not required. "
                "Use a target-specific forwarding proxy.\n");
    } else if (target.importsGetProcAddress) {
        fprintf(stderr,
                "[GATE] REFUSED: target imports GetProcAddress but no load-library API; "
                "GetProcAddress alone cannot load %ls.\n", wanted);
    } else {
        fprintf(stderr,
                "[GATE] REFUSED: target neither imports %ls nor exposes LoadLibrary/GetProcAddress; "
                "the load path cannot be established.\n",
                wanted);
    }

    pg_free_exports(&payloadExports);
    pg_unload_image(&payloadFile);
    pg_free_image_info(&target);
    pg_unload_image(&targetFile);
    return pass;
}

static BOOL pg_remote_read(
    fnNtReadVirtualMemory readMemory,
    HANDLE process,
    ULONG_PTR address,
    void* buffer,
    SIZE_T size)
{
    SIZE_T read = 0;
    NTSTATUS status = readMemory(process, (PVOID)address, buffer, size, &read);
    return NT_SUCCESS(status) && read == size;
}

BOOL PrintLoadedModulesForHandle(HANDLE process, DWORD pid)
{
    if (!process) return FALSE;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return FALSE;

    fnNtReadVirtualMemory readMemory = (fnNtReadVirtualMemory)
        GetProcAddress(ntdll, "NtReadVirtualMemory");
    fnNtQueryInformationProcess queryProcess = (fnNtQueryInformationProcess)
        GetProcAddress(ntdll, "NtQueryInformationProcess");
    if (!readMemory || !queryProcess) return FALSE;

    PROCESS_BASIC_INFORMATION pbi = { 0 };
    ULONG returnLength = 0;
    NTSTATUS status = queryProcess(
        process, ProcessBasicInformation, &pbi, sizeof(pbi), &returnLength);
    if (!NT_SUCCESS(status) || !pbi.PebBaseAddress) {
        fprintf(stderr, "[GATE] Unable to query PEB for PID %lu: 0x%08lX\n",
                pid, (unsigned long)status);
        return FALSE;
    }

    PVOID ldrAddress = NULL;
    SIZE_T ldrRead = 0;
    NTSTATUS ldrStatus = STATUS_INVALID_PARAMETER;
    for (int attempt = 0; attempt < 200; attempt++) {
        ldrAddress = NULL;
        ldrRead = 0;
        ldrStatus = readMemory(
            process,
            (PVOID)((ULONG_PTR)pbi.PebBaseAddress + PG_PEB_LDR_OFFSET_X64),
            &ldrAddress, sizeof(ldrAddress), &ldrRead);
        if (NT_SUCCESS(ldrStatus) && ldrRead == sizeof(ldrAddress) && ldrAddress)
            break;
        Sleep(10);
    }
    if (!NT_SUCCESS(ldrStatus) || ldrRead != sizeof(ldrAddress) || !ldrAddress) {
        fprintf(stderr,
                "[GATE] PEB.Ldr did not initialize for target PID %lu within 2 seconds "
                "(status=0x%08lX read=%zu/%zu ldr=%p).\n",
                pid, (unsigned long)ldrStatus, ldrRead, sizeof(ldrAddress), ldrAddress);
        return FALSE;
    }

    PG_PEB_LDR_DATA ldr = { 0 };
    if (!pg_remote_read(readMemory, process, (ULONG_PTR)ldrAddress,
                        &ldr, sizeof(ldr))) {
        fprintf(stderr, "[GATE] Unable to read PEB_LDR_DATA for PID %lu.\n", pid);
        return FALSE;
    }

    ULONG_PTR listHead = (ULONG_PTR)ldrAddress +
                         offsetof(PG_PEB_LDR_DATA, InLoadOrderModuleList);
    ULONG_PTR current = (ULONG_PTR)ldr.InLoadOrderModuleList.Flink;

    printf("[GATE] Loaded modules for PID %lu:\n", pid);
    for (ULONG i = 0; i < 2048 && current && current != listHead; i++) {
        LIST_ENTRY links;
        if (!pg_remote_read(readMemory, process, current, &links, sizeof(links)))
            return FALSE;

        ULONG_PTR entryAddress = current -
            offsetof(PG_LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
        PG_LDR_DATA_TABLE_ENTRY entry;
        if (!pg_remote_read(readMemory, process, entryAddress, &entry, sizeof(entry)))
            return FALSE;

        WCHAR name[2048] = { 0 };
        WCHAR* fullName = (WCHAR*)malloc(32768 * sizeof(WCHAR));
        if (fullName) ZeroMemory(fullName, 32768 * sizeof(WCHAR));
        ULONG nameBytes = entry.BaseDllName.Length;
        if (nameBytes > sizeof(name) - sizeof(WCHAR))
            nameBytes = sizeof(name) - sizeof(WCHAR);
        if (entry.BaseDllName.Buffer && nameBytes > 0) {
            pg_remote_read(readMemory, process,
                           (ULONG_PTR)entry.BaseDllName.Buffer,
                           name, nameBytes);
            name[nameBytes / sizeof(WCHAR)] = L'\0';
        }

        ULONG fullNameBytes = entry.FullDllName.Length;
        if (fullNameBytes > (32768 - 1) * sizeof(WCHAR))
            fullNameBytes = (32768 - 1) * sizeof(WCHAR);
        if (fullName && entry.FullDllName.Buffer && fullNameBytes > 0) {
            pg_remote_read(readMemory, process,
                           (ULONG_PTR)entry.FullDllName.Buffer,
                           fullName, fullNameBytes);
            fullName[fullNameBytes / sizeof(WCHAR)] = L'\0';
        }

        printf("[GATE]   %p  %ls\n", entry.DllBase,
               (fullName && fullName[0]) ? fullName : (name[0] ? name : L"<unnamed>"));
        free(fullName);
        current = (ULONG_PTR)links.Flink;
    }

    if (current != listHead)
        fprintf(stderr, "[GATE] Loaded-module list was truncated or cyclic for PID %lu.\n", pid);
    return TRUE;
}

BOOL PrintLoadedModulesForPid(DWORD pid)
{
    if (pid == 0) return FALSE;

    HANDLE process = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!process) {
        fprintf(stderr, "[GATE] OpenProcess failed for module enumeration (PID %lu): %lu\n",
                pid, GetLastError());
        return FALSE;
    }

    BOOL result = PrintLoadedModulesForHandle(process, pid);
    CloseHandle(process);
    return result;
}
