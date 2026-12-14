/*
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include <openssl/core_dispatch.h>
#include <openssl/objects.h>
#include <gost/errors.h>
#include "ec_local.h"

GOST_GEN_CTX *GOST_GEN_CTX_new(void *provctx, int type, int selection)
{
    GOST_GEN_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL)
        return NULL;

    ctx->provctx = (PROVIDER_CTX *)provctx;
    ctx->type = type;
    ctx->flags = selection;

    /*
     * No default paramset: it must be given explicitly ("paramset"
     * parameter, -pkeyopt paramset:<name>) or taken from a template key,
     * as in ccengine, gost-engine and OpenSSL's own EC keys.
     */
    ctx->paramset_nid = NID_undef;

    return ctx;
}

void GOST_GEN_CTX_free(GOST_GEN_CTX *ctx)
{
    OPENSSL_clear_free(ctx, sizeof(*ctx));
}

int GOST_GEN_CTX_get_paramset(const GOST_GEN_CTX *ctx)
{
    if (ctx == NULL)
        return NID_undef;
    
    return ctx->paramset_nid;
}

#if 0 /* not used anywhere yet -- kept for future use */
int GOST_GEN_CTX_set_paramset(GOST_GEN_CTX *ctx, int nid)
{
    if (ctx == NULL)
        return OSSL_ERR;

    ctx->paramset_nid = nid;
    return OSSL_OK;
}
#endif

int GOST_GEN_CTX_set_paramset_str(GOST_GEN_CTX *ctx, const char *paramset)
{
    int nid;
    if (ctx == NULL || paramset == NULL)
        return OSSL_ERR;

    nid = gost_paramset_str_to_nid(ctx->type, paramset);

    if (nid == NID_undef)
        return OSSL_ERR;

    ctx->paramset_nid = nid;
    return OSSL_OK;
}

GOST_KEY *GOST_GEN_CTX_generate(GOST_GEN_CTX *ctx)
{
    GOST_KEY *key = NULL;
    const EC_GROUP *paramset;

    if (ctx == NULL || ctx->provctx == NULL)
        return NULL;

    if (ctx->paramset_nid == NID_undef) {
        GOST_error_data(GOST_R_NO_PARAMSET,
                        "%s key needs an explicit parameter set, "
                        "e.g. -pkeyopt paramset:<name>",
                        OBJ_nid2sn(ctx->type));
        return NULL;
    }

#if 0
    /* check that the paramset is valid for the key type */
    if (!gost_paramset_check(ctx->paramset_nid, ctx->type))
        return NULL;
#endif

    key = GOST_KEY_new(ctx->provctx, ctx->type);
    if (key == NULL)
        return NULL;
 
    /* sets key group */
    paramset = GOST_GROUPS_find(ctx->provctx->groups, ctx->paramset_nid);
    if (paramset == NULL || (key->group = EC_GROUP_dup(paramset)) == NULL) {
        GOST_KEY_free(key);
        return NULL;
    }

    /* generate private and public keys */
    if (ctx->flags & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
        if (gost_ec_keygen(key) != OSSL_OK) {
            GOST_KEY_free(key);
            return NULL;
        }
    }

    return key;
}

int GOST_GEN_CTX_set_template(GOST_GEN_CTX *ctx, const GOST_KEY *template)
{
    if (ctx == NULL || template == NULL)
        return OSSL_ERR;

    if (ctx->type != template->type)
        return OSSL_ERR;

    if (template->group == NULL)
        return OSSL_ERR;

    ctx->paramset_nid = EC_GROUP_get_curve_name(template->group);
    if (ctx->paramset_nid == NID_undef)
        return OSSL_ERR;

    return OSSL_OK;
}