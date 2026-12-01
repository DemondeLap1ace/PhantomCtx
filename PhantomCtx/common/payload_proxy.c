#include <Windows.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <stddef.h>
#include <wchar.h>

#include <payload_proxy.h>
#include <pe_image.h>
#include <ntdefs.h>

typedef struct _PXY_REQUIRED {
    WCHAR* name;
    WORD ordinal;
    BOOL byOrdinal;
    BOOL delay;
    BOOL fromImport;
    const PG_EXPORT* originalExport;
} PXY_REQUIRED;

typedef struct _PXY_UNVERIFIED_FORWARDER {
    WCHAR* source;
    WCHAR* target;
    WCHAR* reason;
} PXY_UNVERIFIED_FORWARDER;

typedef struct _PXY_MISSING_EXPORT {
    WCHAR* name;
    WORD ordinal;
    BOOL byOrdinal;
} PXY_MISSING_EXPORT;

typedef struct _PXY_DEPENDENCY {
    WCHAR* name;
    WCHAR* path;
    WCHAR* error;
    BOOL delay;
    BOOL apiSet;
    BOOL replacedOriginal;
    BOOL inspectable;
    SIZE_T requiredCount;
    SIZE_T resolvedCount;
    SIZE_T delegatedCount;
    SIZE_T missingCount;
    PXY_MISSING_EXPORT* requirements;
    SIZE_T requirementCapacity;
    PXY_MISSING_EXPORT* missing;
    SIZE_T missingCapacity;
} PXY_DEPENDENCY;

typedef struct _PXY_PLAN {
    WCHAR* targetPath;
    WCHAR* replacedDll;
    WCHAR* originalInput;
    WCHAR* originalPath;
    WCHAR* originalModule;
    WCHAR* stagedOriginalPath;
    WCHAR* outputDirectory;
    WCHAR* proxyStem;
    WCHAR* proxyDefPath;
    WCHAR* proxySourcePath;
    WCHAR* proxyDllPath;
    WCHAR* proxyLibPath;
    WCHAR* originalLinkDefPath;
    WCHAR* originalLibPath;
    WCHAR* manifestPath;
    WCHAR* payloadPath;
    WCHAR* payloadResourcePath;
    WCHAR* payloadResourceObjectPath;
    WCHAR* payloadName;
    WCHAR* entryExport;
    WCHAR* jsonPath;
    WORD payloadResourceId;
    PXY_REQUIRED* required;
    SIZE_T requiredCount;
    SIZE_T requiredCapacity;
    PXY_UNVERIFIED_FORWARDER* unverifiedForwarders;
    SIZE_T unverifiedForwarderCount;
    SIZE_T unverifiedForwarderCapacity;
    SIZE_T namedImportCount;
    SIZE_T ordinalImportCount;
    SIZE_T delayImportCount;
    SIZE_T missingExportCount;
    SIZE_T closureAddedCount;
    PXY_DEPENDENCY* dependencies;
    SIZE_T dependencyCount;
    SIZE_T dependencyCapacity;
    SIZE_T dependencyRequirementCount;
    SIZE_T dependencyResolvedCount;
    SIZE_T dependencyMissingCount;
    SIZE_T dependencyMissingDllCount;
    SIZE_T dependencyInspectionFailureCount;
    SIZE_T apiSetDependencyCount;
    SIZE_T apiSetRequirementCount;
    BOOL dependencyClosureComplete;
    BOOL payloadProvided;
    BOOL forwardAllExports;
    BOOL buildSucceeded;
    PG_MAPPED_FILE targetFile;
    PG_IMAGE_INFO targetImage;
    const IMAGE_NT_HEADERS64* targetNt;
    BOOL targetLoaded;
    PG_MAPPED_FILE originalFile;
    PG_EXPORTS originalExports;
    const IMAGE_NT_HEADERS64* originalNt;
    BOOL originalLoaded;
    PG_MAPPED_FILE payloadFile;
    PG_IMAGE_INFO payloadImage;
    PG_EXPORTS payloadExports;
    const IMAGE_NT_HEADERS64* payloadNt;
    BOOL payloadLoaded;
    WCHAR error[2048];
} PXY_PLAN;

typedef struct _PXY_ASCII {
    char* data;
    SIZE_T length;
    SIZE_T capacity;
} PXY_ASCII;

#define PXY_PATH_BUFFER_CHARS 32768u
#define PXY_PAYLOAD_RESOURCE_ID_MIN 1000u
#define PXY_PAYLOAD_RESOURCE_ID_MAX 65535u
#define PXY_ORIGINAL_MODULE_MAX 96u

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif

static const PG_EXPORT* pxy_find_export_ordinal(const PG_EXPORTS* exports,
                                                DWORD ordinal);
static WCHAR* pxy_directory_name(const WCHAR* path);
static WCHAR* pxy_join_path(const WCHAR* directory, const WCHAR* name);

static BOOL pxy_ascii_reserve(PXY_ASCII* buffer, SIZE_T extra)
{
    if (!buffer || extra > (SIZE_T)-1 - buffer->length - 1) return FALSE;
    SIZE_T needed = buffer->length + extra + 1;
    if (needed <= buffer->capacity) return TRUE;

    SIZE_T capacity = buffer->capacity ? buffer->capacity : 256;
    while (capacity < needed) {
        if (capacity > (SIZE_T)-1 / 2) {
            capacity = needed;
            break;
        }
        capacity *= 2;
    }

    char* resized = (char*)realloc(buffer->data, capacity);
    if (!resized) return FALSE;
    buffer->data = resized;
    buffer->capacity = capacity;
    return TRUE;
}

static BOOL pxy_random_bytes(void* output, ULONG length)
{
    if (!output || length == 0) return FALSE;
    return BCRYPT_SUCCESS(BCryptGenRandom(
        NULL, (PUCHAR)output, length, BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

static BOOL pxy_random_suffix(WCHAR* output, SIZE_T count)
{
    static const WCHAR alphabet[] = L"0123456789abcdefghijklmnopqrstuvwxyz";
    if (!output || count == 0) return FALSE;

    for (SIZE_T i = 0; i < count; i++) {
        BYTE value = 0;
        do {
            if (!pxy_random_bytes(&value, sizeof(value))) return FALSE;
        } while (value >= 252);
        output[i] = alphabet[value % 36];
    }
    output[count] = L'\0';
    return TRUE;
}

static BOOL pxy_random_payload_resource_id(WORD* resourceId)
{
    if (!resourceId) return FALSE;
    ULONG value = 0;
    if (!pxy_random_bytes(&value, sizeof(value))) return FALSE;
    ULONG span = PXY_PAYLOAD_RESOURCE_ID_MAX - PXY_PAYLOAD_RESOURCE_ID_MIN + 1;
    *resourceId = (WORD)(PXY_PAYLOAD_RESOURCE_ID_MIN + (value % span));
    return TRUE;
}

static BOOL pxy_valid_original_module_name(const WCHAR* name)
{
    if (!name || !name[0]) return FALSE;
    SIZE_T length = wcslen(name);
    if (length > PXY_ORIGINAL_MODULE_MAX) return FALSE;

    for (SIZE_T i = 0; i < length; i++) {
        WCHAR c = name[i];
        if ((c >= L'a' && c <= L'z') ||
            (c >= L'A' && c <= L'Z') ||
            (c >= L'0' && c <= L'9') ||
            c == L'_' || c == L'-')
            continue;
        return FALSE;
    }
    return TRUE;
}

static BOOL pxy_ascii_append_len(PXY_ASCII* buffer, const char* text, SIZE_T length)
{
    if (!buffer || !text) return FALSE;
    if (!pxy_ascii_reserve(buffer, length)) return FALSE;
    memcpy(buffer->data + buffer->length, text, length);
    buffer->length += length;
    buffer->data[buffer->length] = 0;
    return TRUE;
}

static BOOL pxy_ascii_append(PXY_ASCII* buffer, const char* text)
{
    return text && pxy_ascii_append_len(buffer, text, strlen(text));
}

static BOOL pxy_ascii_appendf(PXY_ASCII* buffer, const char* format, ...)
{
    if (!buffer || !format) return FALSE;

    va_list args;
    va_list copy;
    va_start(args, format);
    copy = args;
    int needed = _vscprintf(format, args);
    va_end(args);
    if (needed < 0) return FALSE;
    if (!pxy_ascii_reserve(buffer, (SIZE_T)needed)) return FALSE;

    int written = vsnprintf_s(buffer->data + buffer->length,
                              buffer->capacity - buffer->length,
                              _TRUNCATE, format, copy);
    if (written < 0) return FALSE;
    buffer->length += (SIZE_T)written;
    return TRUE;
}

static void pxy_ascii_free(PXY_ASCII* buffer)
{
    if (!buffer) return;
    free(buffer->data);
    ZeroMemory(buffer, sizeof(*buffer));
}

static BOOL pxy_write_ascii_file(const WCHAR* path, const PXY_ASCII* buffer)
{
    if (!path || !buffer) return FALSE;
    HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"[PROXY] Cannot create '%ls': %lu\n", path, GetLastError());
        return FALSE;
    }

    BOOL ok = TRUE;
    SIZE_T writtenTotal = 0;
    while (writtenTotal < buffer->length) {
        DWORD chunk = (DWORD)((buffer->length - writtenTotal) > MAXDWORD
                                  ? MAXDWORD
                                  : (buffer->length - writtenTotal));
        DWORD written = 0;
        if (!WriteFile(file, buffer->data + writtenTotal, chunk, &written, NULL) ||
            written == 0) {
            ok = FALSE;
            break;
        }
        writtenTotal += written;
    }
    CloseHandle(file);
    return ok;
}

static BOOL pxy_read_ascii_file(const WCHAR* path, char** output)
{
    if (!path || !output) return FALSE;
    *output = NULL;

    HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;

    LARGE_INTEGER size;
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        size.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(file);
        return FALSE;
    }

    SIZE_T length = (SIZE_T)size.QuadPart;
    char* buffer = (char*)malloc(length + 1);
    if (!buffer) {
        CloseHandle(file);
        return FALSE;
    }

    SIZE_T total = 0;
    BOOL ok = TRUE;
    while (total < length) {
        DWORD chunk = (DWORD)((length - total) > MAXDWORD
                                  ? MAXDWORD
                                  : (length - total));
        DWORD read = 0;
        if (!ReadFile(file, buffer + total, chunk, &read, NULL) || read == 0) {
            ok = FALSE;
            break;
        }
        total += read;
    }
    CloseHandle(file);
    if (!ok) {
        free(buffer);
        return FALSE;
    }

    buffer[length] = 0;
    *output = buffer;
    return TRUE;
}

static BOOL pxy_manifest_original_module(const WCHAR* proxyPath, WCHAR** module)
{
    if (!proxyPath || !module) return FALSE;
    *module = NULL;

    WCHAR* directory = pxy_directory_name(proxyPath);
    WCHAR* manifestPath = directory
        ? pxy_join_path(directory, L"proxy-manifest.json") : NULL;
    free(directory);
    if (!manifestPath) return FALSE;

    char* text = NULL;
    BOOL ok = pxy_read_ascii_file(manifestPath, &text);
    free(manifestPath);
    if (!ok) return FALSE;

    const char* field = strstr(text, "\"moduleBase\"");
    if (!field) {
        free(text);
        return FALSE;
    }
    const char* value = strchr(field + strlen("\"moduleBase\""), ':');
    if (!value) {
        free(text);
        return FALSE;
    }
    value++;
    while (*value == ' ' || *value == '\t' || *value == '\r' || *value == '\n')
        value++;
    if (*value != '"') {
        free(text);
        return FALSE;
    }
    value++;

    const char* end = strchr(value, '"');
    if (!end || end == value || (SIZE_T)(end - value) > PXY_ORIGINAL_MODULE_MAX) {
        free(text);
        return FALSE;
    }

    SIZE_T length = (SIZE_T)(end - value);
    WCHAR* result = (WCHAR*)malloc((length + 1) * sizeof(WCHAR));
    if (!result) {
        free(text);
        return FALSE;
    }
    for (SIZE_T i = 0; i < length; i++)
        result[i] = (WCHAR)(unsigned char)value[i];
    result[length] = L'\0';
    free(text);

    if (!pxy_valid_original_module_name(result)) {
        free(result);
        return FALSE;
    }
    *module = result;
    return TRUE;
}

static WCHAR* pxy_dup(const WCHAR* text)
{
    if (!text) return NULL;
    SIZE_T length = wcslen(text);
    WCHAR* result = (WCHAR*)malloc((length + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    memcpy(result, text, (length + 1) * sizeof(WCHAR));
    return result;
}

static WCHAR* pxy_full_path(const WCHAR* path)
{
    if (!path || !path[0]) return NULL;
    DWORD needed = GetFullPathNameW(path, 0, NULL, NULL);
    if (needed == 0) return NULL;
    WCHAR* result = (WCHAR*)malloc(((SIZE_T)needed + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    DWORD written = GetFullPathNameW(path, needed + 1, result, NULL);
    if (written == 0 || written > needed) {
        free(result);
        return NULL;
    }
    return result;
}

static const WCHAR* pxy_file_name(const WCHAR* path)
{
    return pg_basename(path);
}

static WCHAR* pxy_directory_name(const WCHAR* path)
{
    const WCHAR* base = pxy_file_name(path);
    if (!base || base == path) return pxy_dup(L".");
    SIZE_T length = (SIZE_T)(base - path);
    while (length > 1 && (path[length - 1] == L'\\' || path[length - 1] == L'/'))
        length--;
    WCHAR* result = (WCHAR*)malloc((length + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    memcpy(result, path, length * sizeof(WCHAR));
    result[length] = L'\0';
    return result;
}

static WCHAR* pxy_file_stem(const WCHAR* path)
{
    const WCHAR* name = pxy_file_name(path);
    if (!name || !name[0]) return NULL;
    const WCHAR* dot = wcsrchr(name, L'.');
    SIZE_T length = dot && dot != name ? (SIZE_T)(dot - name) : wcslen(name);
    WCHAR* result = (WCHAR*)malloc((length + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    memcpy(result, name, length * sizeof(WCHAR));
    result[length] = L'\0';
    return result;
}

static WCHAR* pxy_join_path(const WCHAR* directory, const WCHAR* name)
{
    if (!directory || !name) return NULL;
    size_t directoryLength = wcslen(directory);
    size_t nameLength = wcslen(name);
    BOOL separator = directoryLength > 0 &&
                     directory[directoryLength - 1] != L'\\' &&
                     directory[directoryLength - 1] != L'/';
    if (directoryLength > (SIZE_T)-1 - nameLength - 2) return NULL;
    WCHAR* result = (WCHAR*)malloc(
        (directoryLength + nameLength + (separator ? 2 : 1)) * sizeof(WCHAR));
    if (!result) return NULL;
    memcpy(result, directory, directoryLength * sizeof(WCHAR));
    size_t offset = directoryLength;
    if (separator) result[offset++] = L'\\';
    memcpy(result + offset, name, (nameLength + 1) * sizeof(WCHAR));
    return result;
}

static BOOL pxy_path_exists(const WCHAR* path)
{
    return path && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES;
}

static BOOL pxy_ends_with(const WCHAR* text, const WCHAR* suffix)
{
    if (!text || !suffix) return FALSE;
    SIZE_T textLength = wcslen(text);
    SIZE_T suffixLength = wcslen(suffix);
    if (suffixLength > textLength) return FALSE;
    return _wcsicmp(text + textLength - suffixLength, suffix) == 0;
}

static BOOL pxy_has_separator(const WCHAR* path)
{
    if (!path) return FALSE;
    return wcschr(path, L'\\') != NULL || wcschr(path, L'/') != NULL;
}

static BOOL pxy_create_directory_tree(const WCHAR* path)
{
    if (!path || !path[0]) return FALSE;
    WCHAR* current = pxy_dup(path);
    if (!current) return FALSE;

    for (WCHAR* p = current; *p; p++) {
        if ((*p == L'\\' || *p == L'/') && p != current &&
            !(p == current + 2 && current[1] == L':')) {
            WCHAR saved = *p;
            *p = L'\0';
            if (!CreateDirectoryW(current, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
                free(current);
                return FALSE;
            }
            *p = saved;
        }
    }

    BOOL ok = CreateDirectoryW(current, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
    free(current);
    return ok;
}

static void pxy_set_error(PXY_PLAN* plan, const WCHAR* format, ...)
{
    if (!plan || !format) return;
    va_list args;
    va_start(args, format);
    vswprintf_s(plan->error, sizeof(plan->error) / sizeof(plan->error[0]),
                format, args);
    va_end(args);
}

static BOOL pxy_copy_file(const WCHAR* source, const WCHAR* destination)
{
    if (!source || !destination) return FALSE;
    if (_wcsicmp(source, destination) == 0) return TRUE;
    if (!CopyFileW(source, destination, FALSE)) {
        fwprintf(stderr, L"[PROXY] Copy failed '%ls' -> '%ls': %lu\n",
                 source, destination, GetLastError());
        return FALSE;
    }
    return TRUE;
}

static BOOL pxy_sha256_file(const WCHAR* path, WCHAR* output, SIZE_T outputCount)
{
    if (!path || !output || outputCount < 65) return FALSE;

    HANDLE file = CreateFileW(path, GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return FALSE;

    BCRYPT_ALG_HANDLE algorithm = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    BYTE* object = NULL;
    BYTE* chunk = NULL;
    BYTE digest[32];
    DWORD objectLength = 0;
    DWORD resultLength = 0;
    BOOL ok = FALSE;

    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(
            &algorithm, BCRYPT_SHA256_ALGORITHM, NULL, 0)))
        goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(
            algorithm, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objectLength,
            sizeof(objectLength), &resultLength, 0)))
        goto cleanup;
    object = (BYTE*)malloc(objectLength);
    if (!object) goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(
            algorithm, &hash, object, objectLength, NULL, 0, 0)))
        goto cleanup;

    chunk = (BYTE*)malloc(64 * 1024);
    if (!chunk) goto cleanup;
    DWORD read = 0;
    while (ReadFile(file, chunk, 64 * 1024, &read, NULL) && read > 0) {
        if (!BCRYPT_SUCCESS(BCryptHashData(hash, chunk, read, 0)))
            goto cleanup;
    }
    if (GetLastError() != ERROR_SUCCESS && GetLastError() != ERROR_HANDLE_EOF)
        goto cleanup;
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash, digest, sizeof(digest), 0)))
        goto cleanup;

    static const WCHAR hex[] = L"0123456789ABCDEF";
    for (SIZE_T i = 0; i < sizeof(digest); i++) {
        output[i * 2] = hex[digest[i] >> 4];
        output[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    output[64] = L'\0';
    ok = TRUE;

cleanup:
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    free(chunk);
    free(object);
    CloseHandle(file);
    return ok;
}

static PXY_REQUIRED* pxy_required_add(PXY_PLAN* plan, const PG_IMPORT* import,
                                      BOOL delay, BOOL fromImport)
{
    if (!plan || !import) return NULL;

    for (SIZE_T i = 0; i < plan->requiredCount; i++) {
        PXY_REQUIRED* existing = &plan->required[i];
        if (existing->byOrdinal == import->byOrdinal) {
            if (existing->byOrdinal && existing->ordinal == import->ordinal) {
                if (delay) existing->delay = TRUE;
                if (fromImport) existing->fromImport = TRUE;
                return existing;
            }
            if (!existing->byOrdinal && pg_names_equal(existing->name, import->name)) {
                if (delay) existing->delay = TRUE;
                if (fromImport) existing->fromImport = TRUE;
                return existing;
            }
        }
    }

    if (plan->requiredCount == plan->requiredCapacity) {
        SIZE_T capacity = plan->requiredCapacity ? plan->requiredCapacity * 2 : 16;
        PXY_REQUIRED* resized = (PXY_REQUIRED*)realloc(
            plan->required, capacity * sizeof(PXY_REQUIRED));
        if (!resized) return NULL;
        SIZE_T oldCapacity = plan->requiredCapacity;
        plan->required = resized;
        plan->requiredCapacity = capacity;
        ZeroMemory(&plan->required[oldCapacity],
                   (capacity - oldCapacity) * sizeof(PXY_REQUIRED));
    }

    PXY_REQUIRED* added = &plan->required[plan->requiredCount];
    ZeroMemory(added, sizeof(*added));
    added->ordinal = import->ordinal;
    added->byOrdinal = import->byOrdinal;
    added->delay = delay;
    added->fromImport = fromImport;
    if (!import->byOrdinal) {
        added->name = pxy_dup(import->name);
        if (!added->name) return NULL;
    }
    plan->requiredCount++;
    if (fromImport) {
        if (import->byOrdinal) plan->ordinalImportCount++;
        else plan->namedImportCount++;
    }
    return added;
}

static PXY_REQUIRED* pxy_required_add_export(PXY_PLAN* plan,
                                             const PG_EXPORT* exportToAdd)
{
    if (!plan || !exportToAdd) return NULL;
    BOOL byOrdinal = exportToAdd->name == NULL;

    for (SIZE_T i = 0; i < plan->requiredCount; i++) {
        PXY_REQUIRED* existing = &plan->required[i];
        if (existing->byOrdinal == byOrdinal) {
            if (byOrdinal && existing->ordinal == exportToAdd->ordinal) return existing;
            if (!byOrdinal && pg_names_equal(existing->name, exportToAdd->name))
                return existing;
        }
    }

    if (plan->requiredCount == plan->requiredCapacity) {
        SIZE_T capacity = plan->requiredCapacity ? plan->requiredCapacity * 2 : 16;
        PXY_REQUIRED* resized = (PXY_REQUIRED*)realloc(
            plan->required, capacity * sizeof(PXY_REQUIRED));
        if (!resized) return NULL;
        SIZE_T oldCapacity = plan->requiredCapacity;
        plan->required = resized;
        plan->requiredCapacity = capacity;
        ZeroMemory(&plan->required[oldCapacity],
                   (capacity - oldCapacity) * sizeof(PXY_REQUIRED));
    }

    PXY_REQUIRED* added = &plan->required[plan->requiredCount];
    ZeroMemory(added, sizeof(*added));
    added->ordinal = exportToAdd->ordinal;
    added->byOrdinal = byOrdinal;
    added->fromImport = FALSE;
    added->originalExport = exportToAdd;
    if (!byOrdinal) {
        added->name = pxy_dup(exportToAdd->name);
        if (!added->name) return NULL;
    }
    plan->requiredCount++;
    plan->closureAddedCount++;
    return added;
}

static BOOL pxy_unverified_add(PXY_PLAN* plan, const WCHAR* source,
                               const WCHAR* target, const WCHAR* reason)
{
    if (!plan || !source || !target || !reason) return FALSE;

    for (SIZE_T i = 0; i < plan->unverifiedForwarderCount; i++) {
        PXY_UNVERIFIED_FORWARDER* existing = &plan->unverifiedForwarders[i];
        if (_wcsicmp(existing->source, source) == 0 &&
            _wcsicmp(existing->target, target) == 0 &&
            _wcsicmp(existing->reason, reason) == 0)
            return TRUE;
    }

    if (plan->unverifiedForwarderCount == plan->unverifiedForwarderCapacity) {
        SIZE_T capacity = plan->unverifiedForwarderCapacity
            ? plan->unverifiedForwarderCapacity * 2 : 8;
        PXY_UNVERIFIED_FORWARDER* resized = (PXY_UNVERIFIED_FORWARDER*)realloc(
            plan->unverifiedForwarders, capacity * sizeof(PXY_UNVERIFIED_FORWARDER));
        if (!resized) return FALSE;
        SIZE_T oldCapacity = plan->unverifiedForwarderCapacity;
        plan->unverifiedForwarders = resized;
        plan->unverifiedForwarderCapacity = capacity;
        ZeroMemory(&plan->unverifiedForwarders[oldCapacity],
                   (capacity - oldCapacity) * sizeof(PXY_UNVERIFIED_FORWARDER));
    }

    PXY_UNVERIFIED_FORWARDER* added =
        &plan->unverifiedForwarders[plan->unverifiedForwarderCount];
    ZeroMemory(added, sizeof(*added));
    added->source = pxy_dup(source);
    added->target = pxy_dup(target);
    added->reason = pxy_dup(reason);
    if (!added->source || !added->target || !added->reason) {
        free(added->source);
        free(added->target);
        free(added->reason);
        ZeroMemory(added, sizeof(*added));
        return FALSE;
    }
    plan->unverifiedForwarderCount++;
    return TRUE;
}

static void pxy_required_label(const PXY_REQUIRED* required,
                               WCHAR* output, SIZE_T outputCount)
{
    if (!required || !output || outputCount == 0) return;
    if (required->byOrdinal) {
        swprintf_s(output, outputCount, L"#%u", required->ordinal);
    } else {
        wcscpy_s(output, outputCount, required->name ? required->name : L"<unnamed>");
    }
}

static BOOL pxy_parse_forwarder_symbol(const WCHAR* target,
                                       BOOL* byOrdinal, WORD* ordinal,
                                       WCHAR** symbol)
{
    if (!target || !byOrdinal || !ordinal || !symbol) return FALSE;
    *byOrdinal = FALSE;
    *ordinal = 0;
    *symbol = NULL;

    const WCHAR* dot = wcschr(target, L'.');
    if (!dot || dot == target || !dot[1]) return FALSE;
    const WCHAR* text = dot + 1;

    if (text[0] == L'#') {
        WCHAR* end = NULL;
        unsigned long value = wcstoul(text + 1, &end, 10);
        if (end == text + 1 || (end && *end) || value > 0xffff) return FALSE;
        *byOrdinal = TRUE;
        *ordinal = (WORD)value;
        return TRUE;
    }

    *symbol = pxy_dup(text);
    return *symbol != NULL;
}

static BOOL pxy_expand_forwarder_target(PXY_PLAN* plan,
                                        const PXY_REQUIRED* source,
                                        const WCHAR* target)
{
    WCHAR sourceLabel[64];
    pxy_required_label(source, sourceLabel, ARRAYSIZE(sourceLabel));

    BOOL byOrdinal = FALSE;
    WORD ordinal = 0;
    WCHAR* symbol = NULL;
    if (!pxy_parse_forwarder_symbol(target, &byOrdinal, &ordinal, &symbol)) {
        BOOL ok = pxy_unverified_add(plan, sourceLabel,
                                     target ? target : L"<empty>",
                                     L"invalid-forwarder-target");
        free(symbol);
        return ok;
    }

    const PG_EXPORT* targetExport = byOrdinal
        ? pxy_find_export_ordinal(&plan->originalExports, ordinal)
        : pg_find_named_export(&plan->originalExports, symbol);
    free(symbol);
    if (!targetExport) {
        return pxy_unverified_add(plan, sourceLabel, target,
                                  L"target-not-exported");
    }

    BOOL wasPresent = FALSE;
    for (SIZE_T i = 0; i < plan->requiredCount; i++) {
        const PXY_REQUIRED* existing = &plan->required[i];
        if ((existing->byOrdinal && targetExport->name == NULL &&
             existing->ordinal == targetExport->ordinal) ||
            (!existing->byOrdinal && targetExport->name &&
             pg_names_equal(existing->name, targetExport->name))) {
            wasPresent = TRUE;
            if (existing->fromImport) return TRUE;
            break;
        }
    }

    PXY_REQUIRED* added = pxy_required_add_export(plan, targetExport);
    if (!added) return FALSE;
    if (wasPresent || added->fromImport) return TRUE;

    if (targetExport->forwarder && targetExport->forwarderTarget) {
        WCHAR addedLabel[64];
        pxy_required_label(added, addedLabel, ARRAYSIZE(addedLabel));
        return pxy_unverified_add(plan, addedLabel,
                                  targetExport->forwarderTarget,
                                  L"deep-forwarder-not-expanded");
    }
    return TRUE;
}

static BOOL pxy_expand_forwarder_closure(PXY_PLAN* plan)
{
    SIZE_T seedCount = plan->requiredCount;
    for (SIZE_T i = 0; i < seedCount; i++) {
        const PXY_REQUIRED* required = &plan->required[i];
        if (required->originalExport &&
            required->originalExport->forwarder &&
            required->originalExport->forwarderTarget) {
            if (!pxy_expand_forwarder_target(
                    plan, required, required->originalExport->forwarderTarget)) {
                pxy_set_error(plan,
                              L"Out of memory while expanding forwarder closure.");
                return FALSE;
            }
        } else if (required->byOrdinal) {
            WCHAR* target = NULL;
            if (pg_get_ordinal_forwarder_target(
                    &plan->originalFile, &plan->originalExports,
                    required->ordinal, &target)) {
                BOOL ok = pxy_expand_forwarder_target(plan, required, target);
                free(target);
                if (!ok) {
                    pxy_set_error(plan,
                                  L"Out of memory while expanding ordinal forwarder closure.");
                    return FALSE;
                }
            }
        }
    }
    return TRUE;
}

static WCHAR* pxy_system_directory(void)
{
    UINT length = GetSystemDirectoryW(NULL, 0);
    if (length == 0) return NULL;
    WCHAR* result = (WCHAR*)malloc(((SIZE_T)length + 1) * sizeof(WCHAR));
    if (!result) return NULL;
    UINT written = GetSystemDirectoryW(result, length + 1);
    if (written == 0 || written > length) {
        free(result);
        return NULL;
    }
    return result;
}

static WCHAR* pxy_resolve_original(const WCHAR* targetPath,
                                   const WCHAR* replacedDll,
                                   const WCHAR* requested)
{
    const WCHAR* input = requested && requested[0] ? requested : replacedDll;
    if (!input) return NULL;

    if (pxy_path_exists(input)) return pxy_full_path(input);
    if (pxy_has_separator(input)) return NULL;

    WCHAR* targetDirectory = pxy_directory_name(targetPath);
    if (!targetDirectory) return NULL;
    WCHAR* candidate = pxy_join_path(targetDirectory, input);
    free(targetDirectory);
    if (candidate && pxy_path_exists(candidate)) {
        WCHAR* full = pxy_full_path(candidate);
        free(candidate);
        return full;
    }
    free(candidate);

    WCHAR* systemDirectory = pxy_system_directory();
    if (!systemDirectory) return NULL;
    candidate = pxy_join_path(systemDirectory, input);
    free(systemDirectory);
    if (candidate && pxy_path_exists(candidate)) {
        WCHAR* full = pxy_full_path(candidate);
        free(candidate);
        return full;
    }
    free(candidate);
    return NULL;
}

static BOOL pxy_api_set_name(const WCHAR* name)
{
    const WCHAR* base = pxy_file_name(name);
    return base &&
           (_wcsnicmp(base, L"api-ms-win-", 11) == 0 ||
            _wcsnicmp(base, L"ext-ms-win-", 11) == 0);
}

static WCHAR* pxy_resolve_dependency_path(const WCHAR* targetPath,
                                          const WCHAR* name)
{
    if (!name || !name[0]) return NULL;
    if (pxy_path_exists(name)) return pxy_full_path(name);
    if (pxy_has_separator(name)) return NULL;

    WCHAR* targetDirectory = pxy_directory_name(targetPath);
    if (!targetDirectory) return NULL;
    WCHAR* candidate = pxy_join_path(targetDirectory, name);
    free(targetDirectory);
    if (candidate && pxy_path_exists(candidate)) {
        WCHAR* full = pxy_full_path(candidate);
        free(candidate);
        return full;
    }
    free(candidate);

    WCHAR* systemDirectory = pxy_system_directory();
    if (!systemDirectory) return NULL;
    candidate = pxy_join_path(systemDirectory, name);
    free(systemDirectory);
    if (candidate && pxy_path_exists(candidate)) {
        WCHAR* full = pxy_full_path(candidate);
        free(candidate);
        return full;
    }
    free(candidate);
    return NULL;
}

static WCHAR* pxy_resolve_loader_dependency(const WCHAR* name)
{
    if (!name || !name[0]) return NULL;
    HMODULE module = LoadLibraryExW(
        name, NULL,
        LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE |
            LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!module) return NULL;

    WCHAR path[PXY_PATH_BUFFER_CHARS];
    DWORD length = GetModuleFileNameW(module, path, ARRAYSIZE(path));
    WCHAR* result = NULL;
    if (length > 0 && length < ARRAYSIZE(path))
        result = pxy_full_path(path);
    FreeLibrary(module);
    return result;
}

static BOOL pxy_dependency_item_matches(const PXY_MISSING_EXPORT* item,
                                        const PG_IMPORT* import)
{
    if (!item || !import || item->byOrdinal != import->byOrdinal) return FALSE;
    if (item->byOrdinal) return item->ordinal == import->ordinal;
    return pg_names_equal(item->name, import->name);
}

static BOOL pxy_dependency_item_add(PXY_MISSING_EXPORT** items,
                                    SIZE_T* count, SIZE_T* capacity,
                                    const PG_IMPORT* import)
{
    if (!items || !count || !capacity || !import) return FALSE;
    for (SIZE_T i = 0; i < *count; i++) {
        if (pxy_dependency_item_matches(&(*items)[i], import)) return TRUE;
    }

    if (*count == *capacity) {
        SIZE_T nextCapacity = *capacity ? *capacity * 2 : 16;
        PXY_MISSING_EXPORT* resized = (PXY_MISSING_EXPORT*)realloc(
            *items, nextCapacity * sizeof(PXY_MISSING_EXPORT));
        if (!resized) return FALSE;
        SIZE_T oldCapacity = *capacity;
        *items = resized;
        *capacity = nextCapacity;
        ZeroMemory(&(*items)[oldCapacity],
                   (nextCapacity - oldCapacity) * sizeof(PXY_MISSING_EXPORT));
    }

    PXY_MISSING_EXPORT* added = &(*items)[*count];
    ZeroMemory(added, sizeof(*added));
    added->byOrdinal = import->byOrdinal;
    added->ordinal = import->ordinal;
    if (!import->byOrdinal) {
        added->name = pxy_dup(import->name);
        if (!added->name) return FALSE;
    }
    (*count)++;
    return TRUE;
}

static BOOL pxy_dependency_missing_matches(const PXY_MISSING_EXPORT* left,
                                           const PXY_MISSING_EXPORT* right)
{
    if (!left || !right || left->byOrdinal != right->byOrdinal) return FALSE;
    if (left->byOrdinal) return left->ordinal == right->ordinal;
    return pg_names_equal(left->name, right->name);
}

static BOOL pxy_dependency_missing_add(PXY_MISSING_EXPORT** items,
                                       SIZE_T* count, SIZE_T* capacity,
                                       const PXY_MISSING_EXPORT* source)
{
    if (!items || !count || !capacity || !source) return FALSE;
    for (SIZE_T i = 0; i < *count; i++) {
        if (pxy_dependency_missing_matches(&(*items)[i], source)) return TRUE;
    }

    if (*count == *capacity) {
        SIZE_T nextCapacity = *capacity ? *capacity * 2 : 16;
        PXY_MISSING_EXPORT* resized = (PXY_MISSING_EXPORT*)realloc(
            *items, nextCapacity * sizeof(PXY_MISSING_EXPORT));
        if (!resized) return FALSE;
        SIZE_T oldCapacity = *capacity;
        *items = resized;
        *capacity = nextCapacity;
        ZeroMemory(&(*items)[oldCapacity],
                   (nextCapacity - oldCapacity) * sizeof(PXY_MISSING_EXPORT));
    }

    PXY_MISSING_EXPORT* added = &(*items)[*count];
    ZeroMemory(added, sizeof(*added));
    added->byOrdinal = source->byOrdinal;
    added->ordinal = source->ordinal;
    if (!source->byOrdinal) {
        if (!source->name) return FALSE;
        added->name = pxy_dup(source->name);
        if (!added->name) return FALSE;
    }
    (*count)++;
    return TRUE;
}

static PXY_DEPENDENCY* pxy_dependency_add(PXY_PLAN* plan, const WCHAR* name,
                                          BOOL delay)
{
    if (!plan || !name || !name[0]) return NULL;

    for (SIZE_T i = 0; i < plan->dependencyCount; i++) {
        PXY_DEPENDENCY* existing = &plan->dependencies[i];
        if (pg_names_equal(existing->name, name)) {
            if (delay) existing->delay = TRUE;
            return existing;
        }
    }

    if (plan->dependencyCount == plan->dependencyCapacity) {
        SIZE_T capacity = plan->dependencyCapacity
            ? plan->dependencyCapacity * 2 : 16;
        PXY_DEPENDENCY* resized = (PXY_DEPENDENCY*)realloc(
            plan->dependencies, capacity * sizeof(PXY_DEPENDENCY));
        if (!resized) return NULL;
        SIZE_T oldCapacity = plan->dependencyCapacity;
        plan->dependencies = resized;
        plan->dependencyCapacity = capacity;
        ZeroMemory(&plan->dependencies[oldCapacity],
                   (capacity - oldCapacity) * sizeof(PXY_DEPENDENCY));
    }

    PXY_DEPENDENCY* added = &plan->dependencies[plan->dependencyCount];
    ZeroMemory(added, sizeof(*added));
    added->name = pxy_dup(name);
    if (!added->name) return NULL;
    added->delay = delay;
    added->apiSet = pxy_api_set_name(name);
    added->replacedOriginal = pg_names_equal(
        pxy_file_name(name), plan->replacedDll);
    if (added->apiSet) plan->apiSetDependencyCount++;
    plan->dependencyCount++;
    return added;
}

static BOOL pxy_dependency_add_imports(PXY_PLAN* plan,
                                       const PG_IMAGE_INFO* image)
{
    if (!plan || !image) return FALSE;
    for (SIZE_T i = 0; i < image->importCount; i++) {
        const PG_IMPORT_DLL* dll = &image->imports[i];
        PXY_DEPENDENCY* dependency = pxy_dependency_add(plan, dll->name, dll->delay);
        if (!dependency) return FALSE;

        for (SIZE_T j = 0; j < dll->functionCount; j++) {
            BOOL present = FALSE;
            for (SIZE_T k = 0; k < dependency->requiredCount; k++) {
                if (pxy_dependency_item_matches(&dependency->requirements[k],
                                                &dll->functions[j])) {
                    present = TRUE;
                    break;
                }
            }
            if (present) continue;
            if (!pxy_dependency_item_add(
                    &dependency->requirements, &dependency->requiredCount,
                    &dependency->requirementCapacity, &dll->functions[j]))
                return FALSE;
            plan->dependencyRequirementCount++;
        }
    }
    return TRUE;
}

static BOOL pxy_dependency_requirement_satisfied(
    const PG_EXPORTS* exports, const PXY_MISSING_EXPORT* requirement)
{
    if (!exports || !requirement) return FALSE;
    if (requirement->byOrdinal) {
        DWORD rva = 0;
        BOOL forwarder = FALSE;
        return pg_get_ordinal_export(
            exports, requirement->ordinal, &rva, &forwarder);
    }
    return pg_find_named_export(exports, requirement->name) != NULL;
}

static BOOL pxy_check_dependency_requirements(PXY_PLAN* plan,
                                              PXY_DEPENDENCY* dependency,
                                              const PG_EXPORTS* exports)
{
    for (SIZE_T i = 0; i < dependency->requiredCount; i++) {
        PXY_MISSING_EXPORT* requirement = &dependency->requirements[i];
        if (pxy_dependency_requirement_satisfied(exports, requirement)) {
            dependency->resolvedCount++;
            plan->dependencyResolvedCount++;
            continue;
        }

        if (!pxy_dependency_missing_add(
                &dependency->missing, &dependency->missingCount,
                &dependency->missingCapacity, requirement))
            return FALSE;
        plan->dependencyMissingCount++;
        plan->dependencyClosureComplete = FALSE;
    }
    return TRUE;
}

static BOOL pxy_inspect_dependency(PXY_PLAN* plan, SIZE_T index)
{
    if (!plan || index >= plan->dependencyCount) return FALSE;
    PXY_DEPENDENCY* dependency = &plan->dependencies[index];

    if (dependency->replacedOriginal) {
        dependency->path = pxy_dup(plan->originalPath);
        if (!dependency->path) return FALSE;
        dependency->inspectable = TRUE;
        return pxy_check_dependency_requirements(
            plan, dependency, &plan->originalExports);
    } else {
        dependency->path = pxy_resolve_dependency_path(
            plan->targetPath, dependency->name);
        if (!dependency->path && dependency->apiSet)
            dependency->path = pxy_resolve_loader_dependency(dependency->name);
    }

    if (!dependency->path) {
        if (dependency->apiSet) {
            dependency->delegatedCount = dependency->requiredCount;
            plan->apiSetRequirementCount += dependency->requiredCount;
            dependency->error = pxy_dup(L"api-set-delegated");
            return TRUE;
        }

        dependency->error = pxy_dup(L"dependency-dll-not-found");
        plan->dependencyMissingDllCount++;
        plan->dependencyClosureComplete = FALSE;
        return TRUE;
    }

    PG_MAPPED_FILE mapped = { 0 };
    const IMAGE_NT_HEADERS64* nt = NULL;
    PG_IMAGE_INFO image = { 0 };
    PG_EXPORTS exports = { 0 };
    BOOL parsed = pg_parse_target(dependency->path, &mapped, &nt, &image);
    if (parsed) parsed = pg_parse_exports(&mapped, nt, &exports);
    if (!parsed) {
        dependency->error = pxy_dup(L"dependency-inspection-failed");
        plan->dependencyInspectionFailureCount++;
        plan->dependencyClosureComplete = FALSE;
        pg_free_exports(&exports);
        pg_free_image_info(&image);
        pg_unload_image(&mapped);
        return TRUE;
    }
    dependency->inspectable = TRUE;
    BOOL complete = pxy_check_dependency_requirements(
        plan, dependency, &exports);
    pg_free_exports(&exports);
    pg_free_image_info(&image);
    pg_unload_image(&mapped);
    return complete;
}

static BOOL pxy_prepare_output_paths(PXY_PLAN* plan)
{
    if (!plan || !plan->outputDirectory || !plan->replacedDll ||
        !plan->originalModule)
        return FALSE;

    plan->proxyStem = pxy_file_stem(plan->replacedDll);
    if (!plan->proxyStem) return FALSE;

    plan->proxyDefPath = pxy_join_path(plan->outputDirectory, plan->proxyStem);
    if (plan->proxyDefPath) {
        WCHAR* defName = NULL;
        SIZE_T length = wcslen(plan->proxyStem);
        defName = (WCHAR*)malloc((length + 5) * sizeof(WCHAR));
        if (defName) {
            memcpy(defName, plan->proxyStem, length * sizeof(WCHAR));
            memcpy(defName + length, L".def", 5 * sizeof(WCHAR));
        }
        free(plan->proxyDefPath);
        plan->proxyDefPath = defName ? pxy_join_path(plan->outputDirectory, defName) : NULL;
        free(defName);
    }
    if (!plan->proxyDefPath) return FALSE;

    WCHAR* fileName = pxy_join_path(plan->proxyStem, L"");
    free(fileName);

    WCHAR* sourceName = (WCHAR*)malloc((wcslen(plan->proxyStem) + 14) * sizeof(WCHAR));
    WCHAR* dllName = (WCHAR*)malloc((wcslen(plan->replacedDll) + 1) * sizeof(WCHAR));
    WCHAR* libName = (WCHAR*)malloc((wcslen(plan->proxyStem) + 11) * sizeof(WCHAR));
    WCHAR* manifestName = pxy_dup(L"proxy-manifest.json");
    WCHAR* payloadResourceName = (WCHAR*)malloc((wcslen(plan->proxyStem) + 14) * sizeof(WCHAR));
    WCHAR* payloadResourceObjectName = (WCHAR*)malloc((wcslen(plan->proxyStem) + 15) * sizeof(WCHAR));
    if (!sourceName || !dllName || !libName || !manifestName ||
        !payloadResourceName || !payloadResourceObjectName) {
        free(sourceName); free(dllName); free(libName); free(manifestName);
        free(payloadResourceName); free(payloadResourceObjectName);
        return FALSE;
    }
    swprintf_s(sourceName, wcslen(plan->proxyStem) + 14, L"%ls_bootstrap.c",
               plan->proxyStem);
    wcscpy_s(dllName, wcslen(plan->replacedDll) + 1, plan->replacedDll);
    swprintf_s(libName, wcslen(plan->proxyStem) + 11, L"%ls_proxy.lib",
               plan->proxyStem);
    swprintf_s(payloadResourceName, wcslen(plan->proxyStem) + 14,
               L"%ls_payload.rc", plan->proxyStem);
    swprintf_s(payloadResourceObjectName, wcslen(plan->proxyStem) + 15,
               L"%ls_payload.res", plan->proxyStem);

    plan->proxySourcePath = pxy_join_path(plan->outputDirectory, sourceName);
    plan->proxyDllPath = pxy_join_path(plan->outputDirectory, dllName);
    plan->proxyLibPath = pxy_join_path(plan->outputDirectory, libName);
    plan->manifestPath = pxy_join_path(plan->outputDirectory, manifestName);
    plan->payloadResourcePath = pxy_join_path(plan->outputDirectory,
                                              payloadResourceName);
    plan->payloadResourceObjectPath = pxy_join_path(plan->outputDirectory,
                                                    payloadResourceObjectName);
    free(sourceName); free(dllName); free(libName); free(manifestName);
    free(payloadResourceName); free(payloadResourceObjectName);

    WCHAR* linkName = (WCHAR*)malloc((wcslen(plan->originalModule) + 10) * sizeof(WCHAR));
    WCHAR* libNameOriginal = (WCHAR*)malloc((wcslen(plan->originalModule) + 5) * sizeof(WCHAR));
    WCHAR* stagedOriginalName = (WCHAR*)malloc((wcslen(plan->originalModule) + 5) * sizeof(WCHAR));
    if (!linkName || !libNameOriginal || !stagedOriginalName) {
        free(linkName); free(libNameOriginal); free(stagedOriginalName);
        return FALSE;
    }
    swprintf_s(linkName, wcslen(plan->originalModule) + 10, L"%ls_link.def",
               plan->originalModule);
    swprintf_s(libNameOriginal, wcslen(plan->originalModule) + 5, L"%ls.lib",
               plan->originalModule);
    swprintf_s(stagedOriginalName, wcslen(plan->originalModule) + 5, L"%ls.dll",
               plan->originalModule);
    plan->originalLinkDefPath = pxy_join_path(plan->outputDirectory, linkName);
    plan->originalLibPath = pxy_join_path(plan->outputDirectory, libNameOriginal);
    plan->stagedOriginalPath = pxy_join_path(plan->outputDirectory, stagedOriginalName);
    free(linkName); free(libNameOriginal); free(stagedOriginalName);

    return plan->proxySourcePath && plan->proxyDllPath && plan->proxyLibPath &&
           plan->manifestPath && plan->originalLinkDefPath &&
           plan->originalLibPath && plan->stagedOriginalPath &&
           plan->payloadResourcePath && plan->payloadResourceObjectPath;
}

static void pxy_free_plan(PXY_PLAN* plan)
{
    if (!plan) return;
    for (SIZE_T i = 0; i < plan->requiredCount; i++)
#pragma warning(suppress: 6001)
        free(plan->required[i].name);
    free(plan->required);
    for (SIZE_T i = 0; i < plan->unverifiedForwarderCount; i++) {
        free(plan->unverifiedForwarders[i].source);
        free(plan->unverifiedForwarders[i].target);
        free(plan->unverifiedForwarders[i].reason);
    }
    free(plan->unverifiedForwarders);
    for (SIZE_T i = 0; i < plan->dependencyCount; i++) {
        PXY_DEPENDENCY* dependency = &plan->dependencies[i];
        for (SIZE_T j = 0; j < dependency->requiredCount; j++)
            free(dependency->requirements[j].name);
        for (SIZE_T j = 0; j < dependency->missingCount; j++)
            free(dependency->missing[j].name);
        free(dependency->requirements);
        free(dependency->missing);
        free(dependency->name);
        free(dependency->path);
        free(dependency->error);
    }
    free(plan->dependencies);
    if (plan->payloadLoaded) {
        pg_free_image_info(&plan->payloadImage);
        pg_free_exports(&plan->payloadExports);
        pg_unload_image(&plan->payloadFile);
    }
    if (plan->originalLoaded) {
        pg_free_exports(&plan->originalExports);
        pg_unload_image(&plan->originalFile);
    }
    if (plan->targetLoaded) {
        pg_free_image_info(&plan->targetImage);
        pg_unload_image(&plan->targetFile);
    }
    free(plan->targetPath);
    free(plan->replacedDll);
    free(plan->originalInput);
    free(plan->originalPath);
    free(plan->originalModule);
    free(plan->stagedOriginalPath);
    free(plan->outputDirectory);
    free(plan->proxyStem);
    free(plan->proxyDefPath);
    free(plan->proxySourcePath);
    free(plan->proxyDllPath);
    free(plan->proxyLibPath);
    free(plan->originalLinkDefPath);
    free(plan->originalLibPath);
    free(plan->manifestPath);
    free(plan->payloadPath);
    free(plan->payloadResourcePath);
    free(plan->payloadResourceObjectPath);
    free(plan->payloadName);
    free(plan->entryExport);
    free(plan->jsonPath);
    ZeroMemory(plan, sizeof(*plan));
}

static BOOL pxy_build_plan(const PROXY_OPTIONS* options, PXY_PLAN* plan)
{
    if (!plan) return FALSE;
    ZeroMemory(plan, sizeof(*plan));
    if (!options || !options->targetPath || !options->replacedDll) {
        fwprintf(stderr, L"[PROXY] Target and replaced DLL are required.\n");
        return FALSE;
    }
    plan->forwardAllExports = options->forwardAllExports;

    plan->targetPath = pxy_full_path(options->targetPath);
    plan->replacedDll = pxy_dup(pxy_file_name(options->replacedDll));
    if (!plan->targetPath || !plan->replacedDll || !plan->replacedDll[0]) {
        pxy_set_error(plan, L"Unable to resolve the target path or DLL name.");
        return FALSE;
    }

    if (!pg_parse_target(plan->targetPath, &plan->targetFile,
                         &plan->targetNt, &plan->targetImage)) {
        pxy_set_error(plan, L"Target image is not a supported native x64 PE.");
        return FALSE;
    }
    plan->targetLoaded = TRUE;

    plan->originalInput = pxy_dup(options->originalDll && options->originalDll[0]
                                      ? options->originalDll
                                      : plan->replacedDll);
    plan->originalPath = pxy_resolve_original(
        plan->targetPath, plan->replacedDll, plan->originalInput);
    if (!plan->originalPath) {
        pxy_set_error(plan, L"Original DLL could not be resolved: %ls",
                      plan->originalInput);
        return FALSE;
    }

    if (!pg_load_image(plan->originalPath, &plan->originalFile,
                       &plan->originalNt) ||
        !pg_parse_exports(&plan->originalFile, plan->originalNt,
                          &plan->originalExports)) {
        pxy_set_error(plan, L"Original DLL export table could not be parsed: %ls",
                      plan->originalPath);
        return FALSE;
    }
    plan->originalLoaded = TRUE;

    WCHAR* replacedStem = pxy_file_stem(plan->replacedDll);
    if (!replacedStem) {
        pxy_set_error(plan, L"Replaced DLL name is invalid.");
        return FALSE;
    }
    if (options->origName && options->origName[0]) {
        if (!pxy_valid_original_module_name(options->origName)) {
            pxy_set_error(plan, L"Invalid --orig-name value.");
            free(replacedStem);
            return FALSE;
        }
        plan->originalModule = pxy_dup(options->origName);
    } else {
        SIZE_T length = wcslen(replacedStem);
        plan->originalModule = (WCHAR*)malloc((length + 10) * sizeof(WCHAR));
        if (plan->originalModule) {
            memcpy(plan->originalModule, replacedStem, length * sizeof(WCHAR));
            plan->originalModule[length] = L'_';
            if (!pxy_random_suffix(plan->originalModule + length + 1, 8)) {
                free(plan->originalModule);
                plan->originalModule = NULL;
            }
        }
    }
    free(replacedStem);
    if (!plan->originalModule) {
        pxy_set_error(plan, L"Unable to construct a randomized original module name.");
        return FALSE;
    }

    for (SIZE_T i = 0; i < plan->targetImage.importCount; i++) {
        const PG_IMPORT_DLL* dll = &plan->targetImage.imports[i];
        if (!pg_names_equal(pxy_file_name(dll->name), plan->replacedDll))
            continue;
        if (dll->delay) plan->delayImportCount += dll->functionCount;
        for (SIZE_T j = 0; j < dll->functionCount; j++) {
            if (!pxy_required_add(plan, &dll->functions[j], dll->delay, TRUE)) {
                pxy_set_error(plan, L"Out of memory while collecting required imports.");
                return FALSE;
            }
        }
    }

    if (plan->requiredCount == 0) {
        pxy_set_error(plan, L"Target has no static or delay import edge for %ls.",
                      plan->replacedDll);
        return FALSE;
    }

    for (SIZE_T i = 0; i < plan->requiredCount; i++) {
        PXY_REQUIRED* required = &plan->required[i];
        if (required->byOrdinal) {
            DWORD rva = 0;
            BOOL forwarder = FALSE;
            if (!pg_get_ordinal_export(&plan->originalExports,
                                       required->ordinal, &rva, &forwarder)) {
                plan->missingExportCount++;
                fwprintf(stderr, L"[PROXY] Missing original export #%u in %ls.\n",
                         required->ordinal, plan->originalPath);
            }
            required->originalExport = pxy_find_export_ordinal(
                &plan->originalExports, required->ordinal);
        } else {
            required->originalExport = pg_find_named_export(
                &plan->originalExports, required->name);
            if (!required->originalExport) {
                plan->missingExportCount++;
                fwprintf(stderr, L"[PROXY] Missing original export %ls in %ls.\n",
                         required->name, plan->originalPath);
            }
        }
    }
    if (plan->missingExportCount > 0) {
        pxy_set_error(plan, L"Original DLL is missing %zu required export(s).",
                      plan->missingExportCount);
        return FALSE;
    }
    if (!plan->forwardAllExports) {
        if (!pxy_expand_forwarder_closure(plan)) return FALSE;
    }
    if (!pxy_dependency_add_imports(plan, &plan->targetImage)) return FALSE;
    plan->dependencyClosureComplete = TRUE;
    for (SIZE_T i = 0; i < plan->dependencyCount; i++) {
        if (!pxy_inspect_dependency(plan, i)) return FALSE;
    }

    if (options->payloadPath && options->payloadPath[0]) {
        plan->payloadProvided = TRUE;
        plan->payloadPath = pxy_full_path(options->payloadPath);
        if (!plan->payloadPath) {
            pxy_set_error(plan, L"Payload path could not be resolved.");
            return FALSE;
        }
        if (!pxy_random_payload_resource_id(&plan->payloadResourceId)) {
            pxy_set_error(plan, L"Unable to generate a random payload resource ID.");
            return FALSE;
        }
        if (!pg_load_image(plan->payloadPath, &plan->payloadFile,
                           &plan->payloadNt) ||
            !pg_parse_exports(&plan->payloadFile, plan->payloadNt,
                              &plan->payloadExports)) {
            pxy_set_error(plan, L"Payload is not a supported native x64 DLL: %ls",
                          plan->payloadPath);
            return FALSE;
        }
        plan->payloadLoaded = TRUE;
        if (!(plan->payloadNt->FileHeader.Characteristics & IMAGE_FILE_DLL)) {
            pxy_set_error(plan, L"Payload is not marked as a DLL.");
            return FALSE;
        }
        if (options->entryExport && options->entryExport[0]) {
            plan->entryExport = pxy_dup(options->entryExport);
            if (!plan->entryExport ||
                !pg_find_named_export(&plan->payloadExports, plan->entryExport)) {
                pxy_set_error(plan, L"Payload does not export entry '%ls'.",
                              options->entryExport);
                return FALSE;
            }
        }
        plan->payloadName = pxy_dup(pxy_file_name(plan->payloadPath));
        if (!plan->payloadName) {
            pxy_set_error(plan, L"Payload file name is invalid.");
            return FALSE;
        }
    }

    if (options->outputDirectory && options->outputDirectory[0]) {
        plan->outputDirectory = pxy_full_path(options->outputDirectory);
        if (!plan->outputDirectory || !pxy_prepare_output_paths(plan)) {
            pxy_set_error(plan, L"Output artifact paths could not be prepared.");
            return FALSE;
        }
    }

    if (options->jsonPath && options->jsonPath[0]) {
        plan->jsonPath = pxy_full_path(options->jsonPath);
        if (!plan->jsonPath) {
            pxy_set_error(plan, L"JSON output path could not be resolved.");
            return FALSE;
        }
    }
    return TRUE;
}

static BOOL pxy_json_string(PXY_ASCII* output, const WCHAR* text)
{
    if (!output) return FALSE;
    if (!text) return pxy_ascii_append(output, "null");
    if (!pxy_ascii_append(output, "\"")) return FALSE;
    for (const WCHAR* p = text; *p; p++) {
        WCHAR c = *p;
        if (c == L'"' || c == L'\\') {
            char pair[3] = { '\\', (char)c, 0 };
            if (!pxy_ascii_append(output, pair)) return FALSE;
        } else if (c == L'\n') {
            if (!pxy_ascii_append(output, "\\n")) return FALSE;
        } else if (c == L'\r') {
            if (!pxy_ascii_append(output, "\\r")) return FALSE;
        } else if (c == L'\t') {
            if (!pxy_ascii_append(output, "\\t")) return FALSE;
        } else if (c >= 0x20 && c <= 0x7e) {
            char single[2] = { (char)c, 0 };
            if (!pxy_ascii_append(output, single)) return FALSE;
        } else {
            if (!pxy_ascii_appendf(output, "\\u%04X", (unsigned)c)) return FALSE;
        }
    }
    return pxy_ascii_append(output, "\"");
}

static BOOL pxy_json_hash(PXY_ASCII* output, const WCHAR* path)
{
    WCHAR hash[65] = { 0 };
    if (!path || !pxy_sha256_file(path, hash, sizeof(hash) / sizeof(hash[0])))
        return pxy_ascii_append(output, "null");
    return pxy_json_string(output, hash);
}

static SIZE_T pxy_full_export_count(const PXY_PLAN* plan)
{
    if (!plan) return 0;
    SIZE_T count = plan->originalExports.namedCount;
    for (DWORD index = 0; index < plan->originalExports.functionCount; index++) {
        DWORD ordinal = plan->originalExports.ordinalBase + index;
        if (plan->originalExports.functionRvas[index] == 0) continue;
        BOOL named = FALSE;
        for (SIZE_T i = 0; i < plan->originalExports.namedCount; i++) {
            if (plan->originalExports.named[i].ordinal == ordinal) {
                named = TRUE;
                break;
            }
        }
        if (!named) count++;
    }
    return count;
}

static BOOL pxy_json_unverified_forwarders(PXY_ASCII* output,
                                           const PXY_PLAN* plan)
{
    if (!output || !plan) return FALSE;
    if (!pxy_ascii_append(output, "  \"unverifiedForwarderTargets\": ["))
        return FALSE;
    for (SIZE_T i = 0; i < plan->unverifiedForwarderCount; i++) {
        const PXY_UNVERIFIED_FORWARDER* item = &plan->unverifiedForwarders[i];
        if (!pxy_ascii_append(output, i ? ",{\"source\": " : "{\"source\": ") ||
            !pxy_json_string(output, item->source) ||
            !pxy_ascii_append(output, ", \"target\": ") ||
            !pxy_json_string(output, item->target) ||
            !pxy_ascii_append(output, ", \"reason\": ") ||
            !pxy_json_string(output, item->reason) ||
            !pxy_ascii_append(output, "}"))
            return FALSE;
    }
    return pxy_ascii_append(output, "],\n");
}

static BOOL pxy_write_plan_json(const PXY_PLAN* plan, const char* mode,
                                BOOL built, const WCHAR* destination)
{
    if (!plan || !mode) return FALSE;
    if (!destination) return TRUE;

    PXY_ASCII json = { 0 };
    BOOL ok = pxy_ascii_append(&json, "{\n") &&
              pxy_ascii_appendf(&json, "  \"schemaVersion\": 1,\n") &&
              pxy_ascii_appendf(&json, "  \"mode\": \"%s\",\n", mode) &&
              pxy_ascii_appendf(&json, "  \"status\": \"%s\",\n",
                                built ? "built" : "ready") &&
              pxy_ascii_appendf(&json, "  \"forwardingMode\": \"%s\",\n",
                                plan->forwardAllExports ? "all-exports" : "closure") &&
              pxy_ascii_appendf(&json, "  \"closureExportCount\": %zu,\n",
                                plan->forwardAllExports
                                    ? pxy_full_export_count(plan)
                                    : plan->requiredCount) &&
              pxy_ascii_appendf(&json, "  \"fullExportCount\": %zu,\n",
                                pxy_full_export_count(plan)) &&
              pxy_ascii_appendf(&json, "  \"closureAddedExports\": %zu,\n",
                                plan->closureAddedCount) &&
              pxy_ascii_appendf(&json, "  \"unverifiedForwarderCount\": %zu,\n",
                                plan->unverifiedForwarderCount) &&
              pxy_json_unverified_forwarders(&json, plan) &&
              pxy_ascii_append(&json, "  \"target\": {\n") &&
              pxy_ascii_append(&json, "    \"path\": ") &&
              pxy_json_string(&json, plan->targetPath) &&
              pxy_ascii_append(&json, ",\n    \"sha256\": ") &&
              pxy_json_hash(&json, plan->targetPath) &&
              pxy_ascii_append(&json, ",\n    \"replacedDll\": ") &&
              pxy_json_string(&json, plan->replacedDll) &&
              pxy_ascii_append(&json, "\n  },\n  \"original\": {\n") &&
              pxy_ascii_append(&json, "    \"path\": ") &&
              pxy_json_string(&json, plan->originalPath) &&
              pxy_ascii_append(&json, ",\n    \"sha256\": ") &&
              pxy_json_hash(&json, plan->originalPath) &&
              pxy_ascii_append(&json, ",\n    \"moduleBase\": ") &&
              pxy_json_string(&json, plan->originalModule) &&
              pxy_ascii_append(&json, "\n  },\n  \"imports\": {\n") &&
              pxy_ascii_appendf(&json, "    \"required\": %zu,\n",
                                plan->namedImportCount + plan->ordinalImportCount) &&
              pxy_ascii_appendf(&json, "    \"named\": %zu,\n",
                                plan->namedImportCount) &&
              pxy_ascii_appendf(&json, "    \"ordinal\": %zu,\n",
                                plan->ordinalImportCount) &&
              pxy_ascii_appendf(&json, "    \"delay\": %zu,\n",
                                plan->delayImportCount) &&
              pxy_ascii_appendf(&json, "    \"missing\": %zu,\n",
                                plan->missingExportCount) &&
              pxy_ascii_append(&json, "    \"items\": [\n");

    SIZE_T importIndex = 0;
    SIZE_T importTotal = plan->namedImportCount + plan->ordinalImportCount;
    for (SIZE_T i = 0; ok && i < plan->requiredCount; i++) {
        const PXY_REQUIRED* item = &plan->required[i];
        if (!item->fromImport) continue;
        ok = pxy_ascii_append(&json, "      {\"kind\": \"") &&
             pxy_ascii_append(&json, item->byOrdinal ? "ordinal" : "name") &&
             pxy_ascii_append(&json, "\", \"value\": ");
        if (ok) {
            if (item->byOrdinal) {
                ok = pxy_ascii_appendf(&json, "%u", item->ordinal);
            } else {
                ok = pxy_json_string(&json, item->name);
            }
        }
        if (ok) {
            importIndex++;
            ok = pxy_ascii_appendf(&json, ", \"delay\": %s}%s\n",
                                   item->delay ? "true" : "false",
                                   importIndex == importTotal ? "" : ",");
        }
    }

    if (ok) {
        ok = pxy_ascii_append(&json, "    ]\n  },\n");
    }

    if (ok) {
        ok = pxy_ascii_append(&json, "  \"dependencies\": {\n") &&
             pxy_ascii_appendf(&json, "    \"dependencyCount\": %zu,\n",
                               plan->dependencyCount) &&
             pxy_ascii_appendf(&json, "    \"requirementCount\": %zu,\n",
                               plan->dependencyRequirementCount) &&
             pxy_ascii_appendf(&json, "    \"resolvedCount\": %zu,\n",
                               plan->dependencyResolvedCount) &&
             pxy_ascii_appendf(&json, "    \"missingCount\": %zu,\n",
                               plan->dependencyMissingCount) &&
             pxy_ascii_appendf(&json, "    \"missingDllCount\": %zu,\n",
                               plan->dependencyMissingDllCount) &&
             pxy_ascii_appendf(&json, "    \"inspectionFailureCount\": %zu,\n",
                               plan->dependencyInspectionFailureCount) &&
             pxy_ascii_appendf(&json, "    \"apiSetDependencyCount\": %zu,\n",
                               plan->apiSetDependencyCount) &&
             pxy_ascii_appendf(&json, "    \"apiSetRequirementCount\": %zu,\n",
                               plan->apiSetRequirementCount) &&
             pxy_ascii_appendf(&json, "    \"closureComplete\": %s,\n",
                               plan->dependencyClosureComplete ? "true" : "false") &&
             pxy_ascii_append(&json, "    \"items\": [\n");
    }

    for (SIZE_T i = 0; ok && i < plan->dependencyCount; i++) {
        const PXY_DEPENDENCY* dependency = &plan->dependencies[i];
        ok = pxy_ascii_append(&json, "      {\"name\": ") &&
             pxy_json_string(&json, dependency->name) &&
             pxy_ascii_append(&json, ", \"path\": ") &&
             pxy_json_string(&json, dependency->path) &&
             pxy_ascii_appendf(&json, ", \"delay\": %s",
                               dependency->delay ? "true" : "false") &&
             pxy_ascii_appendf(&json, ", \"apiSet\": %s",
                               dependency->apiSet ? "true" : "false") &&
             pxy_ascii_appendf(&json, ", \"replacedOriginal\": %s",
                               dependency->replacedOriginal ? "true" : "false") &&
             pxy_ascii_appendf(&json, ", \"inspectable\": %s",
                               dependency->inspectable ? "true" : "false") &&
             pxy_ascii_appendf(&json, ", \"required\": %zu",
                               dependency->requiredCount) &&
             pxy_ascii_appendf(&json, ", \"resolved\": %zu",
                               dependency->resolvedCount) &&
             pxy_ascii_appendf(&json, ", \"delegated\": %zu",
                               dependency->delegatedCount) &&
             pxy_ascii_appendf(&json, ", \"missing\": %zu",
                               dependency->missingCount) &&
             pxy_ascii_append(&json, ", \"error\": ") &&
             pxy_json_string(&json, dependency->error) &&
             pxy_ascii_appendf(&json, "}%s\n",
                               i + 1 == plan->dependencyCount ? "" : ",");
    }

    if (ok) {
        ok = pxy_ascii_append(&json, "    ]\n  },\n  \"payload\": ");
        if (ok && plan->payloadProvided) {
            ok = pxy_ascii_append(&json, "{\n    \"path\": ") &&
                 pxy_json_string(&json, plan->payloadPath) &&
                 pxy_ascii_append(&json, ",\n    \"sha256\": ") &&
                 pxy_json_hash(&json, plan->payloadPath) &&
                 pxy_ascii_append(&json, ",\n    \"entry\": ") &&
                 pxy_json_string(&json, plan->entryExport) &&
                 pxy_ascii_append(&json, ",\n    \"embedded\": true") &&
                 pxy_ascii_append(&json, ",\n    \"resourceType\": \"RCDATA\"") &&
                 pxy_ascii_appendf(&json, ",\n    \"resourceId\": %u",
                                   (unsigned)plan->payloadResourceId) &&
                 pxy_ascii_append(&json, "\n  },\n");
        } else if (ok) {
            ok = pxy_ascii_append(&json, "null,\n");
        }
    }

    if (ok) {
        ok = pxy_ascii_append(&json, "  \"artifacts\": {\n") &&
             pxy_ascii_append(&json, "    \"def\": ") &&
             pxy_json_string(&json, plan->proxyDefPath) &&
             pxy_ascii_append(&json, ",\n    \"source\": ") &&
             pxy_json_string(&json, plan->proxySourcePath) &&
             pxy_ascii_append(&json, ",\n    \"dll\": ") &&
             pxy_json_string(&json, plan->proxyDllPath) &&
             pxy_ascii_append(&json, ",\n    \"originalLib\": ") &&
             pxy_json_string(&json, plan->originalLibPath) &&
             pxy_ascii_append(&json, ",\n    \"stagedOriginal\": ") &&
             pxy_json_string(&json, plan->stagedOriginalPath) &&
             pxy_ascii_append(&json, ",\n    \"payloadResource\": ") &&
             pxy_json_string(&json, plan->payloadProvided
                                        ? plan->payloadResourcePath
                                        : NULL) &&
             pxy_ascii_append(&json, ",\n    \"payloadResourceObject\": ") &&
             pxy_json_string(&json, plan->payloadProvided
                                        ? plan->payloadResourceObjectPath
                                        : NULL) &&
             pxy_ascii_append(&json, "\n  }\n}\n");
    }

    if (ok) ok = pxy_write_ascii_file(destination, &json);
    pxy_ascii_free(&json);
    return ok;
}

static void pxy_print_plan(const PXY_PLAN* plan)
{
    if (!plan) return;
    printf("[PROXY] Target: %ls\n", plan->targetPath);
    printf("[PROXY] Replaced DLL: %ls\n", plan->replacedDll);
    printf("[PROXY] Original DLL: %ls\n", plan->originalPath);
    printf("[PROXY] Staged original module: %ls.dll\n", plan->originalModule);
    printf("[PROXY] Required exports: %zu (named=%zu ordinal=%zu delay=%zu)\n",
           plan->requiredCount, plan->namedImportCount,
           plan->ordinalImportCount, plan->delayImportCount);
    printf("[PROXY] Original named exports: %zu\n",
           plan->originalExports.namedCount);
    printf("[PROXY] Closure exports: %zu (imports=%zu forwarder-added=%zu unverified=%zu)\n",
           plan->forwardAllExports ? pxy_full_export_count(plan) : plan->requiredCount,
           plan->namedImportCount + plan->ordinalImportCount,
           plan->forwardAllExports ? 0 : plan->closureAddedCount,
           plan->forwardAllExports ? 0 : plan->unverifiedForwarderCount);
    printf("[PROXY] Forwarding mode: %ls\n",
           plan->forwardAllExports
               ? L"all original exports"
               : L"target import closure + one-level forwarder targets");
    printf("[PROXY] Dependencies: %zu (requirements=%zu resolved=%zu missing=%zu missingDll=%zu inspectFailures=%zu apiSet=%zu/%zu)\n",
           plan->dependencyCount, plan->dependencyRequirementCount,
           plan->dependencyResolvedCount, plan->dependencyMissingCount,
           plan->dependencyMissingDllCount,
           plan->dependencyInspectionFailureCount,
           plan->apiSetDependencyCount, plan->apiSetRequirementCount);
    printf("[PROXY] Dependency closure: %ls\n",
           plan->dependencyClosureComplete ? L"complete" : L"incomplete");
    for (SIZE_T i = 0; i < plan->dependencyCount; i++) {
        const PXY_DEPENDENCY* dependency = &plan->dependencies[i];
        if (dependency->missingCount > 0 ||
            (dependency->error && !dependency->apiSet)) {
            printf("[PROXY] [DEPENDENCY] %ls: required=%zu resolved=%zu missing=%zu error=%ls\n",
                   dependency->name, dependency->requiredCount,
                   dependency->resolvedCount, dependency->missingCount,
                   dependency->error ? dependency->error : L"missing-export");
        }
    }
    for (SIZE_T i = 0; i < plan->unverifiedForwarderCount; i++) {
        const PXY_UNVERIFIED_FORWARDER* item = &plan->unverifiedForwarders[i];
        printf("[PROXY] [UNVERIFIED] %ls -> %ls (%ls)\n",
               item->source, item->target, item->reason);
    }
    if (plan->payloadProvided) {
        printf("[PROXY] Payload: %ls (embedded RCDATA resource %u)\n",
               plan->payloadPath, (unsigned)plan->payloadResourceId);
        printf("[PROXY] Entry: %ls\n",
               plan->entryExport ? plan->entryExport : L"<load-only>");
    }
}

BOOL ProxyAnalyze(const PROXY_OPTIONS* options)
{
    PXY_PLAN plan;
    if (!pxy_build_plan(options, &plan)) {
        if (plan.error[0]) fwprintf(stderr, L"[PROXY] REFUSED: %ls\n", plan.error);
        pxy_free_plan(&plan);
        return FALSE;
    }

    pxy_print_plan(&plan);
    printf("[PROXY] PASS: all required imports resolve in the original DLL.\n");
    BOOL ok = pxy_write_plan_json(&plan, "analyze", FALSE, plan.jsonPath);
    if (!ok && plan.jsonPath)
        fwprintf(stderr, L"[PROXY] Failed to write JSON plan: %ls\n", plan.jsonPath);
    pxy_free_plan(&plan);
    return ok;
}

typedef struct _PXY_WIDE {
    WCHAR* data;
    SIZE_T length;
    SIZE_T capacity;
} PXY_WIDE;

static BOOL pxy_wide_reserve(PXY_WIDE* buffer, SIZE_T extra)
{
    if (!buffer || extra > (SIZE_T)-1 - buffer->length - 1) return FALSE;
    SIZE_T needed = buffer->length + extra + 1;
    if (needed <= buffer->capacity) return TRUE;
    SIZE_T capacity = buffer->capacity ? buffer->capacity : 256;
    while (capacity < needed) {
        if (capacity > (SIZE_T)-1 / 2) {
            capacity = needed;
            break;
        }
        capacity *= 2;
    }
    WCHAR* resized = (WCHAR*)realloc(buffer->data, capacity * sizeof(WCHAR));
    if (!resized) return FALSE;
    buffer->data = resized;
    buffer->capacity = capacity;
    return TRUE;
}

static BOOL pxy_wide_append(PXY_WIDE* buffer, const WCHAR* text)
{
    if (!buffer || !text) return FALSE;
    SIZE_T length = wcslen(text);
    if (!pxy_wide_reserve(buffer, length)) return FALSE;
    memcpy(buffer->data + buffer->length, text, length * sizeof(WCHAR));
    buffer->length += length;
    buffer->data[buffer->length] = L'\0';
    return TRUE;
}

static BOOL pxy_wide_appendf(PXY_WIDE* buffer, const WCHAR* format, ...)
{
    if (!buffer || !format) return FALSE;
    va_list args;
    va_list copy;
    va_start(args, format);
    copy = args;
    int needed = _vscwprintf(format, args);
    va_end(args);
    if (needed < 0 || !pxy_wide_reserve(buffer, (SIZE_T)needed)) return FALSE;
    int written = vswprintf_s(buffer->data + buffer->length,
                              buffer->capacity - buffer->length,
                              format, copy);
    if (written < 0) return FALSE;
    buffer->length += (SIZE_T)written;
    return TRUE;
}

static BOOL pxy_wide_quote_arg(PXY_WIDE* buffer, const WCHAR* argument)
{
    if (!buffer || !argument) return FALSE;
    if (!pxy_wide_append(buffer, L"\"")) return FALSE;
    SIZE_T backslashes = 0;
    for (const WCHAR* p = argument; ; p++) {
        WCHAR c = *p;
        if (c == L'\\') {
            backslashes++;
            continue;
        }
        if (c == L'"' || c == L'\0') {
            SIZE_T count = backslashes * 2 + (c == L'"' ? 1 : 0);
            for (SIZE_T i = 0; i < count; i++) {
                if (!pxy_wide_append(buffer, L"\\")) return FALSE;
            }
            if (c == L'"' && !pxy_wide_append(buffer, L"\"")) return FALSE;
            if (c == L'\0') break;
            backslashes = 0;
            continue;
        }
        for (SIZE_T i = 0; i < backslashes; i++) {
            if (!pxy_wide_append(buffer, L"\\")) return FALSE;
        }
        backslashes = 0;
        WCHAR single[2] = { c, L'\0' };
        if (!pxy_wide_append(buffer, single)) return FALSE;
    }
    return pxy_wide_append(buffer, L"\"");
}

static void pxy_wide_free(PXY_WIDE* buffer)
{
    if (!buffer) return;
    free(buffer->data);
    ZeroMemory(buffer, sizeof(*buffer));
}

static BOOL pxy_named_covers_ordinal(const PXY_PLAN* plan, DWORD ordinal)
{
    for (SIZE_T i = 0; i < plan->requiredCount; i++) {
        const PXY_REQUIRED* item = &plan->required[i];
        if (!item->byOrdinal && item->originalExport &&
            item->originalExport->ordinal == ordinal)
            return TRUE;
    }
    return FALSE;
}

static BOOL pxy_original_ordinal_named(const PXY_PLAN* plan, DWORD ordinal)
{
    for (SIZE_T i = 0; i < plan->originalExports.namedCount; i++) {
        if (plan->originalExports.named[i].ordinal == ordinal) return TRUE;
    }
    return FALSE;
}

static BOOL pxy_emit_original_unnamed_ordinals(PXY_ASCII* output,
                                               const PXY_PLAN* plan,
                                               BOOL forwarders)
{
    for (DWORD index = 0; index < plan->originalExports.functionCount; index++) {
        DWORD ordinal = plan->originalExports.ordinalBase + index;
        if (plan->originalExports.functionRvas[index] == 0 ||
            pxy_original_ordinal_named(plan, ordinal))
            continue;
        BOOL ok = forwarders
            ? pxy_ascii_appendf(output,
                "    pc_ord_%lu=%ls.#%lu @%lu\n",
                ordinal, plan->originalModule, ordinal, ordinal)
            : pxy_ascii_appendf(output,
                "    pc_ord_%lu @%lu NONAME\n", ordinal, ordinal);
        if (!ok) return FALSE;
    }
    return TRUE;
}

static BOOL pxy_write_proxy_def(const PXY_PLAN* plan)
{
    PXY_ASCII def = { 0 };
    BOOL ok = pxy_ascii_appendf(&def, "LIBRARY %ls\nEXPORTS\n", plan->proxyStem);
    if (ok && plan->forwardAllExports) {
        for (SIZE_T i = 0; ok && i < plan->originalExports.namedCount; i++) {
            const PG_EXPORT* item = &plan->originalExports.named[i];
            if (item->ordinal <= 0xffff) {
                ok = pxy_ascii_appendf(
                    &def, "    %ls=%ls.%ls @%lu\n",
                    item->name, plan->originalModule, item->name,
                    item->ordinal);
            } else {
                ok = pxy_ascii_appendf(
                    &def, "    %ls=%ls.%ls\n",
                    item->name, plan->originalModule, item->name);
            }
        }
        if (ok) ok = pxy_emit_original_unnamed_ordinals(&def, plan, TRUE);
        if (ok) ok = pxy_write_ascii_file(plan->proxyDefPath, &def);
        pxy_ascii_free(&def);
        return ok;
    }

    for (SIZE_T i = 0; ok && i < plan->requiredCount; i++) {
        const PXY_REQUIRED* item = &plan->required[i];
        if (item->byOrdinal) {
            if (pxy_named_covers_ordinal(plan, item->ordinal)) continue;
            ok = pxy_ascii_appendf(
                &def, "    pc_ord_%u=%ls.#%u @%u\n",
                item->ordinal, plan->originalModule,
                item->ordinal, item->ordinal);
        } else if (item->originalExport) {
            if (item->originalExport->ordinal <= 0xffff) {
                ok = pxy_ascii_appendf(
                    &def, "    %ls=%ls.%ls @%lu\n",
                    item->name, plan->originalModule, item->name,
                    item->originalExport->ordinal);
            } else {
                ok = pxy_ascii_appendf(
                    &def, "    %ls=%ls.%ls\n",
                    item->name, plan->originalModule, item->name);
            }
        }
    }
    if (ok) ok = pxy_write_ascii_file(plan->proxyDefPath, &def);
    pxy_ascii_free(&def);
    return ok;
}

static BOOL pxy_write_original_link_def(const PXY_PLAN* plan)
{
    PXY_ASCII def = { 0 };
    BOOL ok = pxy_ascii_appendf(&def, "LIBRARY %ls\nEXPORTS\n",
                                plan->originalModule);
    if (ok && plan->forwardAllExports) {
        for (SIZE_T i = 0; ok && i < plan->originalExports.namedCount; i++)
            ok = pxy_ascii_appendf(&def, "    %ls\n",
                                   plan->originalExports.named[i].name);
        if (ok) ok = pxy_emit_original_unnamed_ordinals(&def, plan, FALSE);
        if (ok) ok = pxy_write_ascii_file(plan->originalLinkDefPath, &def);
        pxy_ascii_free(&def);
        return ok;
    }

    for (SIZE_T i = 0; ok && i < plan->requiredCount; i++) {
        const PXY_REQUIRED* item = &plan->required[i];
        if (!item->byOrdinal) {
            ok = pxy_ascii_appendf(&def, "    %ls\n", item->name);
        } else if (!pxy_named_covers_ordinal(plan, item->ordinal)) {
            ok = pxy_ascii_appendf(&def, "    pc_ord_%u @%u NONAME\n",
                                   item->ordinal, item->ordinal);
        }
    }
    if (ok) ok = pxy_write_ascii_file(plan->originalLinkDefPath, &def);
    pxy_ascii_free(&def);
    return ok;
}

static BOOL pxy_append_ascii_literal(PXY_ASCII* output, const WCHAR* text)
{
    if (!output) return FALSE;
    if (!pxy_ascii_append(output, "\"")) return FALSE;
    if (text) {
        for (const WCHAR* p = text; *p; p++) {
            WCHAR c = *p;
            if (c < 0x20 || c > 0x7e) return FALSE;
            if (c == L'\\' || c == L'"') {
                char pair[3] = { '\\', (char)c, 0 };
                if (!pxy_ascii_append(output, pair)) return FALSE;
            } else {
                char single[2] = { (char)c, 0 };
                if (!pxy_ascii_append(output, single)) return FALSE;
            }
        }
    }
    return pxy_ascii_append(output, "\"");
}

static BOOL pxy_write_payload_resource(const PXY_PLAN* plan)
{
    if (!plan || !plan->payloadProvided) return TRUE;
    if (!plan->payloadPath || !plan->payloadResourcePath) return FALSE;

    PXY_ASCII resource = { 0 };
    BOOL ok = pxy_ascii_append(&resource, "#include <windows.h>\n\n") &&
              pxy_ascii_appendf(&resource, "%u RCDATA ",
                                (unsigned)plan->payloadResourceId) &&
              pxy_append_ascii_literal(&resource, plan->payloadPath) &&
              pxy_ascii_append(&resource, "\n");
    if (ok) ok = pxy_write_ascii_file(plan->payloadResourcePath, &resource);
    pxy_ascii_free(&resource);
    return ok;
}

static BOOL pxy_write_proxy_source(const PXY_PLAN* plan)
{
    PXY_ASCII source = { 0 };
    BOOL ok = pxy_ascii_append(
        &source,
        "#include <Windows.h>\n"
        "#include <string.h>\n\n"
        "#define PC_PAYLOAD_RESOURCE_ID ");
    if (ok) ok = pxy_ascii_appendf(&source, "%uu\n", (unsigned)plan->payloadResourceId);
    if (ok) ok = pxy_ascii_append(
        &source,
        "#define PC_RCDATA_TYPE 10u\n\n"
        "typedef int (WINAPI *PC_ENTRY)(void);\n\n"
        "static const char kEntryName[] = ");
    if (ok) ok = pxy_append_ascii_literal(&source,
                                          plan->entryExport ? plan->entryExport : L"");
    if (ok) ok = pxy_ascii_append(
        &source,
        ";\nstatic volatile LONG g_payloadStarted = 0;\n\n"
        "static void pc_marker(const char* text)\n"
        "{\n"
        "    WCHAR path[32768];\n"
        "    DWORD length = GetEnvironmentVariableW(L\"PHANTOMCTX_PROXY_MARKER\",\n"
        "                                           path, ARRAYSIZE(path));\n"
        "    if (length == 0 || length >= ARRAYSIZE(path) || !text) return;\n"
        "    HANDLE file = CreateFileW(path, FILE_APPEND_DATA,\n"
        "                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,\n"
        "                              NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);\n"
        "    if (file == INVALID_HANDLE_VALUE) return;\n"
        "    DWORD written = 0;\n"
        "    WriteFile(file, text, (DWORD)strlen(text), &written, NULL);\n"
        "    CloseHandle(file);\n"
        "}\n\n"
        "static BOOL pc_range_ok(const BYTE* base, DWORD size,\n"
        "                        const void* pointer, SIZE_T length)\n"
        "{\n"
        "    ULONG_PTR start = (ULONG_PTR)base;\n"
        "    ULONG_PTR end = start + size;\n"
        "    ULONG_PTR value = (ULONG_PTR)pointer;\n"
        "    return value >= start && value <= end && length <= end - value;\n"
        "}\n\n"
        "static HMODULE pc_map_payload(const BYTE* data, DWORD size)\n"
        "{\n"
        "    BYTE* image = NULL;\n"
        "    IMAGE_DOS_HEADER* dos;\n"
        "    IMAGE_NT_HEADERS64* nt;\n"
        "    IMAGE_SECTION_HEADER* section;\n"
        "    DWORD imageSize;\n"
        "    DWORD headerSize;\n"
        "    ULONG_PTR delta;\n"
        "    DWORD i;\n"
        "    DWORD importRva;\n"
        "    DWORD importSize;\n"
        "    DWORD tlsRva;\n"
        "    DWORD tlsSize;\n\n"
        "#define PC_MAP_FAIL(message) do { pc_marker(message); goto fail; } while (0)\n"
        "    if (!pc_range_ok(data, size, data, sizeof(IMAGE_DOS_HEADER)))\n"
        "        PC_MAP_FAIL(\"payload-map-dos-failed\\n\");\n"
        "    dos = (IMAGE_DOS_HEADER*)data;\n"
        "    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0)\n"
        "        PC_MAP_FAIL(\"payload-map-dos-signature-failed\\n\");\n"
        "    if ((DWORD)dos->e_lfanew > size ||\n"
        "        size - (DWORD)dos->e_lfanew < sizeof(IMAGE_NT_HEADERS64))\n"
        "        PC_MAP_FAIL(\"payload-map-nt-failed\\n\");\n"
        "    nt = (IMAGE_NT_HEADERS64*)(data + dos->e_lfanew);\n"
        "    if (nt->Signature != IMAGE_NT_SIGNATURE ||\n"
        "        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||\n"
        "        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)\n"
        "        PC_MAP_FAIL(\"payload-map-format-failed\\n\");\n"
        "    imageSize = nt->OptionalHeader.SizeOfImage;\n"
        "    headerSize = nt->OptionalHeader.SizeOfHeaders;\n"
        "    if (!imageSize || headerSize > size || headerSize > imageSize)\n"
        "        PC_MAP_FAIL(\"payload-map-size-failed\\n\");\n\n"
        "    image = (BYTE*)VirtualAlloc(\n"
        "        (PVOID)(ULONG_PTR)nt->OptionalHeader.ImageBase, imageSize,\n"
        "        MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);\n"
        "    if (!image) {\n"
        "        image = (BYTE*)VirtualAlloc(NULL, imageSize,\n"
        "            MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);\n"
        "    }\n"
        "    if (!image) PC_MAP_FAIL(\"payload-map-alloc-failed\\n\");\n"
        "    memcpy(image, data, headerSize);\n\n"
        "    section = IMAGE_FIRST_SECTION(nt);\n"
        "    if (!pc_range_ok(data, size, section,\n"
        "            (SIZE_T)nt->FileHeader.NumberOfSections * sizeof(*section)))\n"
        "        PC_MAP_FAIL(\"payload-map-sections-failed\\n\");\n"
        "    for (i = 0; i < nt->FileHeader.NumberOfSections; i++) {\n"
        "        DWORD copySize = section[i].SizeOfRawData;\n"
        "        if (section[i].Misc.VirtualSize &&\n"
        "            copySize > section[i].Misc.VirtualSize)\n"
        "            copySize = section[i].Misc.VirtualSize;\n"
        "        if (!copySize) continue;\n"
        "        if (section[i].PointerToRawData > size ||\n"
        "            copySize > size - section[i].PointerToRawData ||\n"
        "            section[i].VirtualAddress >= imageSize ||\n"
        "            copySize > imageSize - section[i].VirtualAddress)\n"
        "            PC_MAP_FAIL(\"payload-map-section-bounds-failed\\n\");\n"
        "        memcpy(image + section[i].VirtualAddress,\n"
        "               data + section[i].PointerToRawData, copySize);\n"
        "    }\n\n"
        "    delta = (ULONG_PTR)image - (ULONG_PTR)nt->OptionalHeader.ImageBase;\n"
        "    if (delta && nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {\n"
        "        DWORD relocRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;\n"
        "        DWORD relocSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;\n"
        "        BYTE* cursor;\n"
        "        BYTE* end;\n"
        "        if (relocRva >= imageSize || relocSize > imageSize - relocRva)\n"
        "            PC_MAP_FAIL(\"payload-map-reloc-bounds-failed\\n\");\n"
        "        cursor = image + relocRva;\n"
        "        end = cursor + relocSize;\n"
        "        while (cursor + sizeof(IMAGE_BASE_RELOCATION) <= end) {\n"
        "            IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)cursor;\n"
        "            WORD* entries;\n"
        "            DWORD entryCount;\n"
        "            DWORD j;\n"
        "            if (block->SizeOfBlock < sizeof(*block) ||\n"
        "                block->SizeOfBlock > (DWORD)(end - cursor))\n"
        "                PC_MAP_FAIL(\"payload-map-reloc-block-failed\\n\");\n"
        "            entries = (WORD*)(block + 1);\n"
        "            entryCount = (block->SizeOfBlock - sizeof(*block)) / sizeof(WORD);\n"
        "            for (j = 0; j < entryCount; j++) {\n"
        "                WORD entry = entries[j];\n"
        "                DWORD type = entry >> 12;\n"
        "                DWORD offset = entry & 0x0FFF;\n"
        "                BYTE* target;\n"
        "                if (!type) continue;\n"
        "                if (type != IMAGE_REL_BASED_DIR64)\n"
        "                    PC_MAP_FAIL(\"payload-map-reloc-type-failed\\n\");\n"
        "                target = image + block->VirtualAddress + offset;\n"
        "                if (!pc_range_ok(image, imageSize, target, sizeof(ULONG_PTR)))\n"
        "                    PC_MAP_FAIL(\"payload-map-reloc-target-failed\\n\");\n"
        "                *(ULONG_PTR*)target += delta;\n"
        "            }\n"
        "            cursor += block->SizeOfBlock;\n"
        "        }\n"
        "    }\n\n"
        "    importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;\n"
        "    importSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;\n"
        "    if (importSize) {\n"
        "        IMAGE_IMPORT_DESCRIPTOR* descriptor;\n"
        "        if (importRva >= imageSize || importSize > imageSize - importRva)\n"
        "            PC_MAP_FAIL(\"payload-map-import-bounds-failed\\n\");\n"
        "        descriptor = (IMAGE_IMPORT_DESCRIPTOR*)(image + importRva);\n"
        "        for (i = 0; i < 1024; i++, descriptor++) {\n"
        "            HMODULE dependency;\n"
        "            DWORD lookupRva;\n"
        "            IMAGE_THUNK_DATA64* lookup;\n"
        "            IMAGE_THUNK_DATA64* iat;\n"
        "            DWORD j;\n"
        "            if (!descriptor->Name && !descriptor->FirstThunk) break;\n"
        "            if (!pc_range_ok(image, imageSize, descriptor, sizeof(*descriptor)) ||\n"
        "                descriptor->Name >= imageSize || !descriptor->FirstThunk)\n"
        "                PC_MAP_FAIL(\"payload-map-import-descriptor-failed\\n\");\n"
        "            dependency = LoadLibraryA((const char*)(image + descriptor->Name));\n"
        "            if (!dependency)\n"
        "                PC_MAP_FAIL(\"payload-map-import-library-failed\\n\");\n"
        "            lookupRva = descriptor->OriginalFirstThunk\n"
        "                ? descriptor->OriginalFirstThunk : descriptor->FirstThunk;\n"
        "            if (lookupRva >= imageSize || descriptor->FirstThunk >= imageSize)\n"
        "                PC_MAP_FAIL(\"payload-map-import-thunk-failed\\n\");\n"
        "            lookup = (IMAGE_THUNK_DATA64*)(image + lookupRva);\n"
        "            iat = (IMAGE_THUNK_DATA64*)(image + descriptor->FirstThunk);\n"
        "            for (j = 0; j < 65536 && lookup[j].u1.AddressOfData; j++) {\n"
        "                FARPROC proc;\n"
        "                if (!pc_range_ok(image, imageSize, &lookup[j], sizeof(lookup[j])) ||\n"
        "                    !pc_range_ok(image, imageSize, &iat[j], sizeof(iat[j])))\n"
        "                    PC_MAP_FAIL(\"payload-map-import-entry-failed\\n\");\n"
        "                if (lookup[j].u1.Ordinal & IMAGE_ORDINAL_FLAG64) {\n"
        "                    WORD ordinal = (WORD)(lookup[j].u1.Ordinal & 0xFFFF);\n"
        "                    proc = GetProcAddress(dependency, (LPCSTR)(ULONG_PTR)ordinal);\n"
        "                } else {\n"
        "                    DWORD nameRva = (DWORD)lookup[j].u1.AddressOfData;\n"
        "                    IMAGE_IMPORT_BY_NAME* importName;\n"
        "                    if (nameRva >= imageSize ||\n"
        "                        !pc_range_ok(image, imageSize, image + nameRva,\n"
        "                                     sizeof(IMAGE_IMPORT_BY_NAME)))\n"
        "                        PC_MAP_FAIL(\"payload-map-import-name-failed\\n\");\n"
        "                    importName = (IMAGE_IMPORT_BY_NAME*)(image + nameRva);\n"
        "                    proc = GetProcAddress(dependency, (LPCSTR)importName->Name);\n"
        "                }\n"
        "                if (!proc) PC_MAP_FAIL(\"payload-map-import-symbol-failed\\n\");\n"
        "                iat[j].u1.Function = (ULONG_PTR)proc;\n"
        "            }\n"
        "        }\n"
        "    }\n\n"
        "    tlsRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;\n"
        "    tlsSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size;\n"
        "    if (tlsSize) {\n"
        "        IMAGE_TLS_DIRECTORY64* tls;\n"
        "        PIMAGE_TLS_CALLBACK* callbacks;\n"
        "        if (tlsRva >= imageSize || tlsSize < sizeof(IMAGE_TLS_DIRECTORY64) ||\n"
        "            tlsSize > imageSize - tlsRva)\n"
        "            PC_MAP_FAIL(\"payload-map-tls-bounds-failed\\n\");\n"
        "        tls = (IMAGE_TLS_DIRECTORY64*)(image + tlsRva);\n"
        "        callbacks = (PIMAGE_TLS_CALLBACK*)(ULONG_PTR)tls->AddressOfCallBacks;\n"
        "        if (callbacks) {\n"
        "            if (!pc_range_ok(image, imageSize, callbacks, sizeof(*callbacks)))\n"
        "                PC_MAP_FAIL(\"payload-map-tls-callback-failed\\n\");\n"
        "            for (i = 0; i < 64 && callbacks[i]; i++) {\n"
        "                if (!pc_range_ok(image, imageSize, &callbacks[i], sizeof(callbacks[i])))\n"
        "                    PC_MAP_FAIL(\"payload-map-tls-entry-failed\\n\");\n"
        "                callbacks[i]((PVOID)image, DLL_PROCESS_ATTACH, NULL);\n"
        "            }\n"
        "        }\n"
        "    }\n\n"
        "    if (nt->OptionalHeader.AddressOfEntryPoint) {\n"
        "        typedef BOOL (WINAPI *PC_DLLMAIN)(HINSTANCE, DWORD, LPVOID);\n"
        "        PC_DLLMAIN entry;\n"
        "        DWORD entryRva = nt->OptionalHeader.AddressOfEntryPoint;\n"
        "        if (entryRva >= imageSize)\n"
        "            PC_MAP_FAIL(\"payload-map-entry-bounds-failed\\n\");\n"
        "        entry = (PC_DLLMAIN)(image + entryRva);\n"
        "        if (!entry((HINSTANCE)image, DLL_PROCESS_ATTACH, NULL))\n"
        "            PC_MAP_FAIL(\"payload-map-entry-failed\\n\");\n"
        "    }\n"
        "    return (HMODULE)image;\n\n"
        "fail:\n"
        "    if (image) VirtualFree(image, 0, MEM_RELEASE);\n"
        "    return NULL;\n"
        "#undef PC_MAP_FAIL\n"
        "}\n\n"
        "static FARPROC pc_find_payload_export(HMODULE module, const char* name)\n"
        "{\n"
        "    BYTE* image = (BYTE*)module;\n"
        "    IMAGE_DOS_HEADER* dos;\n"
        "    IMAGE_NT_HEADERS64* nt;\n"
        "    DWORD exportRva;\n"
        "    DWORD exportSize;\n"
        "    IMAGE_EXPORT_DIRECTORY* exports;\n"
        "    DWORD* names;\n"
        "    WORD* ordinals;\n"
        "    DWORD* functions;\n"
        "    DWORD i;\n"
        "    DWORD imageSize;\n"
        "    if (!image || !name) return NULL;\n"
        "    dos = (IMAGE_DOS_HEADER*)image;\n"
        "    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return NULL;\n"
        "    nt = (IMAGE_NT_HEADERS64*)(image + dos->e_lfanew);\n"
        "    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;\n"
        "    imageSize = nt->OptionalHeader.SizeOfImage;\n"
        "    exportRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;\n"
        "    exportSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;\n"
        "    if (!exportRva || exportRva >= imageSize || exportSize > imageSize - exportRva)\n"
        "        return NULL;\n"
        "    exports = (IMAGE_EXPORT_DIRECTORY*)(image + exportRva);\n"
        "    if (!pc_range_ok(image, imageSize, exports, sizeof(*exports)) ||\n"
        "        exports->NumberOfNames > 65536 || exports->NumberOfFunctions > 65536)\n"
        "        return NULL;\n"
        "    names = (DWORD*)(image + exports->AddressOfNames);\n"
        "    ordinals = (WORD*)(image + exports->AddressOfNameOrdinals);\n"
        "    functions = (DWORD*)(image + exports->AddressOfFunctions);\n"
        "    if (!pc_range_ok(image, imageSize, names,\n"
        "            (SIZE_T)exports->NumberOfNames * sizeof(*names)) ||\n"
        "        !pc_range_ok(image, imageSize, ordinals,\n"
        "            (SIZE_T)exports->NumberOfNames * sizeof(*ordinals)) ||\n"
        "        !pc_range_ok(image, imageSize, functions,\n"
        "            (SIZE_T)exports->NumberOfFunctions * sizeof(*functions)))\n"
        "        return NULL;\n"
        "    for (i = 0; i < exports->NumberOfNames; i++) {\n"
        "        const char* candidate;\n"
        "        WORD index;\n"
        "        DWORD functionRva;\n"
        "        if (names[i] >= imageSize) continue;\n"
        "        candidate = (const char*)(image + names[i]);\n"
        "        if (strcmp(candidate, name) != 0) continue;\n"
        "        index = ordinals[i];\n"
        "        if (index >= exports->NumberOfFunctions) return NULL;\n"
        "        functionRva = functions[index];\n"
        "        if (!functionRva || functionRva >= imageSize) return NULL;\n"
        "        if (functionRva >= exportRva && functionRva < exportRva + exportSize)\n"
        "            return NULL;\n"
        "        return (FARPROC)(image + functionRva);\n"
        "    }\n"
        "    return NULL;\n"
        "}\n\n"
        "static DWORD WINAPI pc_payload_thread(LPVOID parameter)\n"
        "{\n"
        "    HINSTANCE instance = (HINSTANCE)parameter;\n"
        "    if (InterlockedCompareExchange(&g_payloadStarted, 1, 0) != 0) {\n"
        "        pc_marker(\"payload-duplicate-skipped\\n\");\n"
        "        return 0;\n"
        "    }\n"
        "    pc_marker(\"proxy-loaded\\n\");\n"
        "    HRSRC info = FindResourceW(instance,\n"
        "        (LPCWSTR)(ULONG_PTR)PC_PAYLOAD_RESOURCE_ID,\n"
        "        (LPCWSTR)(ULONG_PTR)PC_RCDATA_TYPE);\n"
        "    if (!info) {\n"
        "        pc_marker(\"payload-resource-missing\\n\");\n"
        "        return 1;\n"
        "    }\n"
        "    DWORD payloadSize = SizeofResource(instance, info);\n"
        "    HGLOBAL loaded = LoadResource(instance, info);\n"
        "    const BYTE* payloadData = loaded\n"
        "        ? (const BYTE*)LockResource(loaded) : NULL;\n"
        "    if (!payloadSize || !payloadData) {\n"
        "        pc_marker(\"payload-resource-lock-failed\\n\");\n"
        "        return 2;\n"
        "    }\n"
        "    HMODULE payload = pc_map_payload(payloadData, payloadSize);\n"
        "    if (!payload) {\n"
        "        pc_marker(\"payload-map-failed\\n\");\n"
        "        return 3;\n"
        "    }\n"
        "    pc_marker(\"payload-loaded\\n\");\n"
        "    if (!kEntryName[0]) {\n"
        "        pc_marker(\"payload-load-only\\n\");\n"
        "        return 0;\n"
        "    }\n\n"
        "    PC_ENTRY entry = (PC_ENTRY)pc_find_payload_export(payload, kEntryName);\n"
        "    if (!entry) {\n"
        "        pc_marker(\"payload-entry-missing\\n\");\n"
        "        return 3;\n"
        "    }\n"
        "    pc_marker(\"payload-start-called\\n\");\n"
        "    int result = entry();\n"
        "    (void)result;\n"
        "    pc_marker(\"payload-start-returned\\n\");\n"
        "    return 0;\n"
        "}\n\n"
        "BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)\n"
        "{\n"
        "    (void)reserved;\n"
        "    if (reason == DLL_PROCESS_ATTACH) {\n"
        "        DisableThreadLibraryCalls(instance);\n"
        "        HANDLE thread = CreateThread(NULL, 0, pc_payload_thread,\n"
        "                                     (LPVOID)instance, 0, NULL);\n"
        "        if (thread) CloseHandle(thread);\n"
        "        else pc_marker(\"payload-thread-failed\\n\");\n"
        "    }\n"
        "    return TRUE;\n"
        "}\n");
    if (ok) ok = pxy_write_ascii_file(plan->proxySourcePath, &source);
    pxy_ascii_free(&source);
    return ok;
}

static BOOL pxy_find_tool(const WCHAR* name, WCHAR* path, DWORD count)
{
    WCHAR* filePart = NULL;
    DWORD length = SearchPathW(NULL, name, NULL, count, path, &filePart);
    return length > 0 && length < count;
}

static BOOL pxy_run_process(const WCHAR* application, const WCHAR* arguments,
                            const WCHAR* workingDirectory)
{
    PXY_WIDE commandLine = { 0 };
    if (!pxy_wide_quote_arg(&commandLine, application) ||
        !pxy_wide_append(&commandLine, arguments)) {
        pxy_wide_free(&commandLine);
        return FALSE;
    }

    STARTUPINFOW startup = { 0 };
    PROCESS_INFORMATION process = { 0 };
    startup.cb = sizeof(startup);
    BOOL created = CreateProcessW(
        application, commandLine.data, NULL, NULL, TRUE, 0, NULL,
        workingDirectory, &startup, &process);
    if (!created) {
        fwprintf(stderr, L"[PROXY] CreateProcess failed for '%ls': %lu\n",
                 application, GetLastError());
        pxy_wide_free(&commandLine);
        return FALSE;
    }

    WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exitCode = 1;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    pxy_wide_free(&commandLine);
    if (exitCode != 0) {
        fwprintf(stderr, L"[PROXY] '%ls' exited with code %lu.\n",
                 application, exitCode);
        return FALSE;
    }
    return TRUE;
}

static BOOL pxy_build_original_lib(const PXY_PLAN* plan, const WCHAR* libPath)
{
    WCHAR* libTool = (WCHAR*)malloc(PXY_PATH_BUFFER_CHARS * sizeof(WCHAR));
    if (!libTool) return FALSE;
    if (!pxy_find_tool(L"lib.exe", libTool, PXY_PATH_BUFFER_CHARS)) {
        fwprintf(stderr, L"[PROXY] lib.exe was not found in PATH.\n");
        free(libTool);
        return FALSE;
    }

    PXY_WIDE arguments = { 0 };
    BOOL ok = pxy_wide_append(&arguments, L" /nologo /machine:x64 /def:") &&
              pxy_wide_quote_arg(&arguments, plan->originalLinkDefPath) &&
              pxy_wide_append(&arguments, L" /out:") &&
              pxy_wide_quote_arg(&arguments, libPath);
    if (ok) ok = pxy_run_process(libTool, arguments.data, plan->outputDirectory);
    pxy_wide_free(&arguments);
    free(libTool);
    return ok;
}

static BOOL pxy_build_payload_resource(const PXY_PLAN* plan)
{
    if (!plan || !plan->payloadProvided) return TRUE;
    if (!plan->payloadResourcePath || !plan->payloadResourceObjectPath) return FALSE;

    WCHAR* resourceCompiler = (WCHAR*)malloc(PXY_PATH_BUFFER_CHARS * sizeof(WCHAR));
    if (!resourceCompiler) return FALSE;
    if (!pxy_find_tool(L"rc.exe", resourceCompiler, PXY_PATH_BUFFER_CHARS)) {
        fwprintf(stderr, L"[PROXY] rc.exe was not found in PATH. "
                         L"Run from a Visual Studio developer prompt.\n");
        free(resourceCompiler);
        return FALSE;
    }

    PXY_WIDE arguments = { 0 };
    BOOL ok = pxy_wide_append(&arguments, L" /nologo /fo ") &&
              pxy_wide_quote_arg(&arguments, plan->payloadResourceObjectPath) &&
              pxy_wide_append(&arguments, L" ") &&
              pxy_wide_quote_arg(&arguments, plan->payloadResourcePath);
    if (ok) ok = pxy_run_process(resourceCompiler, arguments.data,
                                 plan->outputDirectory);
    pxy_wide_free(&arguments);
    free(resourceCompiler);
    return ok;
}

static BOOL pxy_build_proxy_dll(const PXY_PLAN* plan)
{
    WCHAR* clTool = (WCHAR*)malloc(PXY_PATH_BUFFER_CHARS * sizeof(WCHAR));
    if (!clTool) return FALSE;
    if (!pxy_find_tool(L"cl.exe", clTool, PXY_PATH_BUFFER_CHARS)) {
        fwprintf(stderr, L"[PROXY] cl.exe was not found in PATH. "
                         L"Run from a Visual Studio developer prompt.\n");
        free(clTool);
        return FALSE;
    }

    WCHAR objectName[1024];
    if (swprintf_s(objectName, ARRAYSIZE(objectName), L"%ls.obj",
                   plan->proxyStem) <= 0)
        return FALSE;
    WCHAR* objectPath = pxy_join_path(plan->outputDirectory, objectName);
    if (!objectPath) return FALSE;

    PXY_WIDE arguments = { 0 };
    BOOL ok = pxy_wide_append(&arguments, L" /nologo /W4 /WX /O2 /LD ") &&
              pxy_wide_quote_arg(&arguments, plan->proxySourcePath) &&
              pxy_wide_append(&arguments, L" /Fo:") &&
              pxy_wide_quote_arg(&arguments, objectPath);
    if (ok && plan->payloadProvided) {
        ok = pxy_wide_append(&arguments, L" ") &&
             pxy_wide_quote_arg(&arguments, plan->payloadResourceObjectPath);
    }
    if (ok) ok = pxy_wide_append(&arguments, L" /link /DEF:") &&
              pxy_wide_quote_arg(&arguments, plan->proxyDefPath) &&
              pxy_wide_append(&arguments, L" ") &&
              pxy_wide_quote_arg(&arguments, plan->originalLibPath) &&
              pxy_wide_append(&arguments, L" /OUT:") &&
              pxy_wide_quote_arg(&arguments, plan->proxyDllPath) &&
              pxy_wide_append(&arguments, L" /IMPLIB:") &&
              pxy_wide_quote_arg(&arguments, plan->proxyLibPath);
    if (ok) ok = pxy_run_process(clTool, arguments.data, plan->outputDirectory);
    pxy_wide_free(&arguments);
    free(objectPath);
    free(clTool);
    return ok;
}

static BOOL pxy_prepare_artifacts(PXY_PLAN* plan)
{
    if (!plan || !plan->outputDirectory) return FALSE;
    if (!pxy_create_directory_tree(plan->outputDirectory)) {
        pxy_set_error(plan, L"Unable to create output directory: %ls",
                      plan->outputDirectory);
        return FALSE;
    }
    if (!pxy_copy_file(plan->originalPath, plan->stagedOriginalPath)) {
        pxy_set_error(plan, L"Unable to stage original DLL.");
        return FALSE;
    }
    if (!pxy_write_original_link_def(plan) ||
        !pxy_write_proxy_def(plan) ||
        !pxy_write_proxy_source(plan) ||
        !pxy_write_payload_resource(plan)) {
        pxy_set_error(plan, L"Unable to write generated proxy artifacts.");
        return FALSE;
    }
    return TRUE;
}

BOOL ProxyGenerate(const PROXY_OPTIONS* options)
{
    PXY_PLAN plan;
    if (!options || !options->outputDirectory || !options->outputDirectory[0]) {
        fwprintf(stderr, L"[PROXY] generate requires --out-dir.\n");
        return FALSE;
    }
    if (!pxy_build_plan(options, &plan)) {
        if (plan.error[0]) fwprintf(stderr, L"[PROXY] REFUSED: %ls\n", plan.error);
        pxy_free_plan(&plan);
        return FALSE;
    }

    pxy_print_plan(&plan);
    if (!pxy_prepare_artifacts(&plan) ||
        !pxy_build_payload_resource(&plan) ||
        !pxy_build_original_lib(&plan, plan.originalLibPath) ||
        !pxy_build_proxy_dll(&plan)) {
        if (plan.error[0]) fwprintf(stderr, L"[PROXY] REFUSED: %ls\n", plan.error);
        pxy_write_plan_json(&plan, "generate", FALSE, plan.manifestPath);
        pxy_free_plan(&plan);
        return FALSE;
    }

    plan.buildSucceeded = TRUE;
    BOOL manifestOk = pxy_write_plan_json(
        &plan, "generate", TRUE, plan.manifestPath);
    BOOL jsonOk = TRUE;
    if (plan.jsonPath)
        jsonOk = pxy_write_plan_json(&plan, "generate", TRUE, plan.jsonPath);
    if (!manifestOk || !jsonOk) {
        fwprintf(stderr, L"[PROXY] Proxy built but manifest writing failed.\n");
        pxy_free_plan(&plan);
        return FALSE;
    }

    printf("[PROXY] PASS: built proxy %ls\n", plan.proxyDllPath);
    printf("[PROXY] Staged original: %ls\n", plan.stagedOriginalPath);
    printf("[PROXY] Manifest: %ls\n", plan.manifestPath);
    pxy_free_plan(&plan);
    return TRUE;
}

static const PG_EXPORT* pxy_find_export_ordinal(const PG_EXPORTS* exports,
                                                DWORD ordinal)
{
    for (SIZE_T i = 0; i < exports->namedCount; i++) {
        if (exports->named[i].ordinal == ordinal)
            return &exports->named[i];
    }
    return NULL;
}

static BOOL pxy_forwarder_matches(const PXY_PLAN* plan,
                                  const PXY_REQUIRED* required,
                                  const PG_EXPORT* proxyExport)
{
    if (!plan || !required || !proxyExport || !proxyExport->forwarder ||
        !proxyExport->forwarderTarget || !proxyExport->forwarderTarget[0])
        return FALSE;

    const WCHAR* target = proxyExport->forwarderTarget;
    const WCHAR* dot = wcschr(target, L'.');
    if (!dot || dot == target || !dot[1]) return FALSE;

    SIZE_T moduleLength = (SIZE_T)(dot - target);
    SIZE_T expectedLength = wcslen(plan->originalModule);
    if (moduleLength != expectedLength ||
        _wcsnicmp(target, plan->originalModule, moduleLength) != 0)
        return FALSE;

    const WCHAR* exportName = dot + 1;
    if (required->byOrdinal) {
        WCHAR ordinalText[32];
        swprintf_s(ordinalText, ARRAYSIZE(ordinalText), L"#%u", required->ordinal);
        if (_wcsicmp(exportName, ordinalText) == 0) return TRUE;
        const PG_EXPORT* original = pxy_find_export_ordinal(
            &plan->originalExports, required->ordinal);
        return original && original->name &&
               _wcsicmp(exportName, original->name) == 0;
    }
    return _wcsicmp(exportName, required->name) == 0;
}

BOOL ProxyVerify(const PROXY_OPTIONS* options)
{
    if (!options || !options->payloadPath || !options->payloadPath[0]) {
        fwprintf(stderr, L"[PROXY] verify requires --dll-path <PROXY>.\n");
        return FALSE;
    }

    PROXY_OPTIONS effective = *options;
    WCHAR* manifestModule = NULL;
    if (!effective.origName || !effective.origName[0]) {
        WCHAR* proxyPath = pxy_full_path(effective.payloadPath);
        BOOL loaded = proxyPath &&
                      pxy_manifest_original_module(proxyPath, &manifestModule);
        free(proxyPath);
        if (!loaded) {
            fwprintf(stderr,
                     L"[PROXY] verify requires --orig-name or proxy-manifest.json "
                     L"next to --dll-path.\n");
            return FALSE;
        }
        effective.origName = manifestModule;
    }

    PXY_PLAN plan;
    BOOL planBuilt = pxy_build_plan(&effective, &plan);
    free(manifestModule);
    if (!planBuilt) {
        if (plan.error[0]) fwprintf(stderr, L"[PROXY] REFUSED: %ls\n", plan.error);
        pxy_free_plan(&plan);
        return FALSE;
    }

    PG_MAPPED_FILE proxyFile;
    const IMAGE_NT_HEADERS64* proxyNt = NULL;
    PG_EXPORTS proxyExports = { 0 };
    WCHAR* proxyPath = pxy_full_path(options->payloadPath);
    BOOL ok = proxyPath &&
              pg_load_image(proxyPath, &proxyFile, &proxyNt) &&
              pg_parse_exports(&proxyFile, proxyNt, &proxyExports);
    if (!ok) {
        fwprintf(stderr, L"[PROXY] REFUSED: proxy image could not be parsed.\n");
        free(proxyPath);
        pxy_free_plan(&plan);
        return FALSE;
    }

    SIZE_T verified = 0;
    if (plan.forwardAllExports) {
        for (SIZE_T i = 0; ok && i < plan.originalExports.namedCount; i++) {
            const PG_EXPORT* original = &plan.originalExports.named[i];
            const PG_EXPORT* proxyExport = pg_find_named_export(
                &proxyExports, original->name);
            if (!proxyExport || !proxyExport->forwarder ||
                !proxyExport->forwarderTarget) {
                fwprintf(stderr, L"[PROXY] MISSING full-surface export: %ls\n",
                         original->name);
                ok = FALSE;
                continue;
            }
            WCHAR expected[2048];
            swprintf_s(expected, ARRAYSIZE(expected), L"%ls.%ls",
                       plan.originalModule, original->name);
            if (_wcsicmp(proxyExport->forwarderTarget, expected) != 0) {
                fwprintf(stderr, L"[PROXY] INVALID full-surface forwarder for %ls: %ls\n",
                         original->name, proxyExport->forwarderTarget);
                ok = FALSE;
                continue;
            }
            verified++;
        }
        for (DWORD index = 0; ok && index < plan.originalExports.functionCount;
             index++) {
            DWORD ordinal = plan.originalExports.ordinalBase + index;
            if (plan.originalExports.functionRvas[index] == 0 ||
                pxy_original_ordinal_named(&plan, ordinal))
                continue;
            const PG_EXPORT* proxyExport = pxy_find_export_ordinal(
                &proxyExports, ordinal);
            WCHAR expected[128];
            swprintf_s(expected, ARRAYSIZE(expected), L"%ls.#%lu",
                       plan.originalModule, ordinal);
            if (!proxyExport || !proxyExport->forwarder ||
                !proxyExport->forwarderTarget ||
                _wcsicmp(proxyExport->forwarderTarget, expected) != 0) {
                fwprintf(stderr, L"[PROXY] INVALID full-surface ordinal forwarder: #%lu\n",
                         ordinal);
                ok = FALSE;
                continue;
            }
            verified++;
        }
    } else for (SIZE_T i = 0; i < plan.requiredCount; i++) {
        const PXY_REQUIRED* required = &plan.required[i];
        const PG_EXPORT* proxyExport = required->byOrdinal
            ? pxy_find_export_ordinal(&proxyExports, required->ordinal)
            : pg_find_named_export(&proxyExports, required->name);
        if (!proxyExport) {
            fwprintf(stderr, L"[PROXY] MISSING proxy export: ");
            if (required->byOrdinal) fwprintf(stderr, L"#%u\n", required->ordinal);
            else fwprintf(stderr, L"%ls\n", required->name);
            ok = FALSE;
            continue;
        }
        if (!pxy_forwarder_matches(&plan, required, proxyExport)) {
            fwprintf(stderr,
                     L"[PROXY] INVALID forwarder for %ls: %ls\n",
                     required->byOrdinal ? L"<ordinal>" : required->name,
                     proxyExport->forwarderTarget ? proxyExport->forwarderTarget
                                                  : L"<none>");
            ok = FALSE;
            continue;
        }
        verified++;
    }

    if (ok) {
        printf("[PROXY] PASS: verified %zu forwarding exports to %ls (%ls).\n",
               verified, plan.originalModule,
               plan.forwardAllExports ? L"all-exports" : L"closure");
        if (!plan.forwardAllExports && plan.unverifiedForwarderCount > 0) {
            printf("[PROXY] INFO: %zu deep forwarder target(s) remain unverified.\n",
                   plan.unverifiedForwarderCount);
        }
    }
    pg_free_exports(&proxyExports);
    pg_unload_image(&proxyFile);
    free(proxyPath);
    pxy_free_plan(&plan);
    return ok;
}

