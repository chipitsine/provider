/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdarg.h>
#include <openssl/crypto.h>
#include <gost/errors.h>

/*
 * Reason strings in OSSL_ITEM format, ordered by numeric value.
 * Returned by GOST_get_strings() for OSSL_FUNC_provider_get_reason_strings.
 */
#define C(str) (void *)(str)
static const OSSL_ITEM gost_str_reasons[] = {
    { GOST_R_BAD_KEY_PARAMETERS_FORMAT, C("bad key parameters format") },
    { GOST_R_BAD_PKEY_PARAMETERS_FORMAT, C("bad pkey parameters format") },
    { GOST_R_CANNOT_PACK_EPHEMERAL_KEY, C("cannot pack ephemeral key") },
    { GOST_R_CIPHER_NOT_FOUND, C("cipher not found") },
    { GOST_R_ERROR_COMPUTING_SHARED_KEY, C("error computing shared key") },
    { GOST_R_ERROR_PARSING_KEY_TRANSPORT_INFO,
        C("error parsing key transport info") },
    { GOST_R_ERROR_POINT_MUL, C("error point mul") },
    { GOST_R_INCOMPATIBLE_PEER_KEY, C("incompatible peer key") },
    { GOST_R_INVALID_CIPHER_PARAMS, C("invalid cipher params") },
    { GOST_R_INVALID_CIPHER_PARAM_OID, C("invalid cipher param oid") },
    { GOST_R_INVALID_DIGEST_TYPE, C("invalid digest type") },
    { GOST_R_INVALID_IV_LENGTH, C("invalid iv length") },
    { GOST_R_INVALID_MAC_KEY_LENGTH, C("invalid mac key length") },
    { GOST_R_INVALID_MAC_KEY_SIZE, C("invalid mac key size") },
    { GOST_R_INVALID_MAC_PARAMS, C("invalid mac params") },
    { GOST_R_INVALID_MAC_SIZE, C("invalid mac size") },
    { GOST_R_INVALID_PARAMSET, C("invalid paramset") },
    { GOST_R_KEY_IS_NOT_INITIALIZED, C("key is not initialized") },
    { GOST_R_KEY_PARAMETERS_MISSING, C("key parameters missing") },
    { GOST_R_MAC_KEY_NOT_SET, C("mac key not set") },
    { GOST_R_NO_PEER_KEY, C("no peer key") },
    { GOST_R_RNG_ERROR, C("rng error") },
    { GOST_R_SIGNATURE_MISMATCH, C("signature mismatch") },
    { GOST_R_SIGNATURE_PARTS_GREATER_THAN_Q,
        C("signature parts greater than q") },
    { GOST_R_UKM_NOT_SET, C("ukm not set") },
    { GOST_R_BAD_ORDER, C("bad order") },
    { GOST_R_BAD_MAC, C("bad mac") },
    { GOST_R_INVALID_CIPHER, C("invalid cipher") },
    { GOST_R_ERROR_COMPUTING_EXPORT_KEYS, C("error computing export keys") },
    { GOST_R_CANNOT_UNPACK_EPHEMERAL_KEY, C("cannot unpack ephemeral key") },
    { GOST_R_OUTPUT_BUFFER_TOO_SMALL, C("output buffer too small") },
    { GOST_R_OPENSSL_NOT_PATCHED, C("openssl not patched for gost-provider") },
    { GOST_R_OPENSSL_VERSION_MISMATCH, C("openssl version mismatch") },
    { GOST_R_NO_PARAMSET, C("paramset not specified") },
    { GOST_R_PUBLIC_KEY_NOT_IN_SUBGROUP, C("public key not in subgroup") },
    { GOST_R_INVALID_PUBLIC_KEY_ENCODING, C("invalid public key encoding") },
    { 0, NULL }
};
#undef C

const OSSL_ITEM *GOST_get_strings(void *provctx)
{
    (void)provctx;
    return gost_str_reasons;
}

/*
 * ====================================================================
 * Reporting through the core (provider-base(7))
 * ====================================================================
 *
 * The core's error functions are the same for every instance of the
 * provider; the handle is per instance. Errors carry no provider
 * context, so the handle of any live instance is used: every instance
 * has the same reason strings, filed by the core under that instance's
 * library number. Instances are removed on teardown, so a handle is
 * never used after the core has freed it; the lock keeps teardown from
 * racing with a thread that is reporting an error.
 *
 * The lock lives as long as the module: it is created once per load and
 * freed by GOST_err_cleanup(), which the module destructor calls
 * (source/provider.c), so that it does not leak when the core unloads the
 * module after the last library context using it is freed. At process
 * exit the destructor runs before the instances are torn down; the last
 * GOST_err_detach() frees the lock then.
 *
 * TODO: refactor to the canonical form, as in pkcs11-provider: pass the
 * provider context to every error call and take the handle from it, so
 * that this list, its lock and the module destructor go away.
 */
#define GOST_ERR_MAX_INSTANCES 16

static OSSL_FUNC_core_new_error_fn *c_new_error = NULL;
static OSSL_FUNC_core_set_error_debug_fn *c_set_error_debug = NULL;
static OSSL_FUNC_core_vset_error_fn *c_vset_error = NULL;

/* The live instances, and the lock that guards the list */
static struct {
    const OSSL_CORE_HANDLE *handles[GOST_ERR_MAX_INSTANCES];
    CRYPTO_RWLOCK *lock;
    CRYPTO_ONCE once; /* creates the lock */
    int lock_ok;
    /* Set by GOST_err_cleanup() when it ran with live instances */
    int lock_orphaned;
} instances = { .once = CRYPTO_ONCE_STATIC_INIT };

static void instances_lock_init(void)
{
    instances.lock = CRYPTO_THREAD_lock_new();
    instances.lock_ok = instances.lock != NULL;
}

int GOST_err_attach(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in)
{
    int i, ret = OSSL_ERR;

    for (; in->function_id != 0; in++) {
        switch (in->function_id) {
        case OSSL_FUNC_CORE_NEW_ERROR:
            c_new_error = OSSL_FUNC_core_new_error(in);
            break;
        case OSSL_FUNC_CORE_SET_ERROR_DEBUG:
            c_set_error_debug = OSSL_FUNC_core_set_error_debug(in);
            break;
        case OSSL_FUNC_CORE_VSET_ERROR:
            c_vset_error = OSSL_FUNC_core_vset_error(in);
            break;
        default:
            break;
        }
    }
    if (c_new_error == NULL || c_set_error_debug == NULL
        || c_vset_error == NULL)
        return OSSL_ERR;

    if (!CRYPTO_THREAD_run_once(&instances.once, instances_lock_init)
        || !instances.lock_ok
        || !CRYPTO_THREAD_write_lock(instances.lock))
        return OSSL_ERR;
    for (i = 0; i < GOST_ERR_MAX_INSTANCES; i++) {
        if (instances.handles[i] == NULL) {
            instances.handles[i] = handle;
            ret = OSSL_OK;
            break;
        }
    }
    CRYPTO_THREAD_unlock(instances.lock);
    return ret;
}

void GOST_err_detach(const OSSL_CORE_HANDLE *handle)
{
    int i, live = 0;

    if (!instances.lock_ok || !CRYPTO_THREAD_write_lock(instances.lock))
        return;
    for (i = 0; i < GOST_ERR_MAX_INSTANCES; i++) {
        if (instances.handles[i] == handle)
            instances.handles[i] = NULL;
        live |= instances.handles[i] != NULL;
    }
    /*
     * The module destructor has already run and left the lock to us (see
     * GOST_err_cleanup()): the last instance frees it, since the core may
     * unload the module right after this teardown, losing the only
     * reference to the lock.
     */
    if (live || !instances.lock_orphaned) {
        CRYPTO_THREAD_unlock(instances.lock);
        return;
    }
    instances.lock_ok = 0;
    CRYPTO_THREAD_unlock(instances.lock);
    CRYPTO_THREAD_lock_free(instances.lock);
    instances.lock = NULL;
}

/*
 * When the module is unloaded, the core has torn every instance down, and
 * the lock is freed. At process exit instances may still be live: libcrypto
 * tears them down in its own destructor, which runs after this module's,
 * and then unloads the module, so that instances.lock no longer refers to
 * the lock (a direct leak under LeakSanitizer). The lock is then left to
 * GOST_err_detach() of the last instance.
 */
void GOST_err_cleanup(void)
{
    int i, live = 0;

    if (!instances.lock_ok || !CRYPTO_THREAD_write_lock(instances.lock))
        return;
    for (i = 0; i < GOST_ERR_MAX_INSTANCES && !live; i++)
        live = instances.handles[i] != NULL;
    if (!live)
        instances.lock_ok = 0;
    else
        instances.lock_orphaned = 1;
    CRYPTO_THREAD_unlock(instances.lock);
    if (live)
        return;
    CRYPTO_THREAD_lock_free(instances.lock);
    instances.lock = NULL;
}

/* core_vset_error() takes a va_list; there is no format here */
static void core_set_error(const OSSL_CORE_HANDLE *handle, uint32_t reason,
    const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    c_vset_error(handle, reason, fmt, args);
    va_end(args);
}

static int raise_via_core(const char *file, int line, const char *func,
    uint32_t reason, const char *fmt, va_list *args)
{
    const OSSL_CORE_HANDLE *handle = NULL;
    int i;

    if (!instances.lock_ok || !CRYPTO_THREAD_read_lock(instances.lock))
        return 0;
    /* The most recently attached live instance */
    for (i = GOST_ERR_MAX_INSTANCES - 1; i >= 0 && handle == NULL; i--)
        handle = instances.handles[i];
    if (handle != NULL) {
        c_new_error(handle);
        c_set_error_debug(handle, file, line, func);
        if (fmt != NULL)
            c_vset_error(handle, reason, fmt, *args);
        else
            core_set_error(handle, reason, NULL);
    }
    CRYPTO_THREAD_unlock(instances.lock);
    return handle != NULL;
}

/*
 * ====================================================================
 * Fallback without a provider (e.g. the internals tests linking
 * gost_core directly): there is no core, so the error is raised with
 * libcrypto's ERR functions under a library number of our own. No
 * reason strings are loaded for it -- the code and the location are
 * reported, the text is not.
 * ====================================================================
 */
static int standalone_lib = 0;
static CRYPTO_ONCE standalone_once = CRYPTO_ONCE_STATIC_INIT;

static void standalone_init(void)
{
    standalone_lib = ERR_get_next_error_library();
}

static void raise_standalone(const char *file, int line, const char *func,
    uint32_t reason, const char *fmt, va_list *args)
{
    int lib, r;

    ERR_new();
    ERR_set_debug(file, line, func);
    if (ERR_GET_LIB(reason) != 0) {
        lib = ERR_GET_LIB(reason);
        r = ERR_GET_REASON(reason);
    } else {
        lib = CRYPTO_THREAD_run_once(&standalone_once, standalone_init)
            ? standalone_lib
            : 0;
        r = (int)reason;
    }
    if (fmt != NULL)
        ERR_vset_error(lib, r, fmt, *args);
    else
        ERR_set_error(lib, r, NULL);
}

void gost_raise(const char *file, int line, const char *func, uint32_t reason)
{
    if (!raise_via_core(file, line, func, reason, NULL, NULL))
        raise_standalone(file, line, func, reason, NULL, NULL);
}

void gost_raise_data(const char *file, int line, const char *func,
    uint32_t reason, const char *fmt, ...)
{
    va_list args;

    va_start(args, fmt);
    if (!raise_via_core(file, line, func, reason, fmt, &args))
        raise_standalone(file, line, func, reason, fmt, &args);
    va_end(args);
}
