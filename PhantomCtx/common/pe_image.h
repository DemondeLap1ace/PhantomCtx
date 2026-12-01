#pragma once
#include <Windows.h>

typedef struct _PG_MAPPED_FILE {
    HANDLE file;
    HANDLE mapping;
    const BYTE* base;
    SIZE_T size;
} PG_MAPPED_FILE;

typedef struct _PG_IMPORT {
    WCHAR* name;
    WORD ordinal;
    BOOL byOrdinal;
} PG_IMPORT;

typedef struct _PG_IMPORT_DLL {
    WCHAR* name;
    PG_IMPORT* functions;
    SIZE_T functionCount;
    SIZE_T functionCapacity;
    BOOL delay;
} PG_IMPORT_DLL;

typedef struct _PG_IMAGE_INFO {
    PG_IMPORT_DLL* imports;
    SIZE_T importCount;
    SIZE_T importCapacity;
    BOOL importsLoadLibrary;
    BOOL importsGetProcAddress;
} PG_IMAGE_INFO;

typedef struct _PG_EXPORT {
    WCHAR* name;
    WCHAR* forwarderTarget;
    DWORD ordinal;
    DWORD rva;
    BOOL forwarder;
} PG_EXPORT;

typedef struct _PG_EXPORTS {
    PG_EXPORT* named;
    SIZE_T namedCount;
    SIZE_T namedCapacity;
    DWORD* functionRvas;
    DWORD ordinalBase;
    DWORD functionCount;
    DWORD directoryRva;
    DWORD directorySize;
} PG_EXPORTS;

BOOL pg_load_image(const WCHAR* path, PG_MAPPED_FILE* file,
                   const IMAGE_NT_HEADERS64** nt);
void pg_unload_image(PG_MAPPED_FILE* file);
void pg_free_image_info(PG_IMAGE_INFO* image);
BOOL pg_parse_target(const WCHAR* path, PG_MAPPED_FILE* mapped,
                     const IMAGE_NT_HEADERS64** nt, PG_IMAGE_INFO* image);
BOOL pg_parse_exports(const PG_MAPPED_FILE* file,
                      const IMAGE_NT_HEADERS64* nt,
                      PG_EXPORTS* exports);
void pg_free_exports(PG_EXPORTS* exports);
const PG_EXPORT* pg_find_named_export(const PG_EXPORTS* exports,
                                      const WCHAR* name);
BOOL pg_get_ordinal_export(const PG_EXPORTS* exports, WORD ordinal,
                           DWORD* rva, BOOL* forwarder);
BOOL pg_get_ordinal_forwarder_target(const PG_MAPPED_FILE* file,
                                     const PG_EXPORTS* exports, WORD ordinal,
                                     WCHAR** target);
const WCHAR* pg_basename(const WCHAR* path);
BOOL pg_names_equal(const WCHAR* a, const WCHAR* b);
