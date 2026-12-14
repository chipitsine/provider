/*
 * Copyright (c) 2005-2013 Cryptocom LTD
 * Copyright (c) 2026 The gost-provider Authors
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Based on gost_params.c of gost-engine
 * (https://github.com/gost-engine/engine).
 */

/*
 * Definitions of GOST R 34.10 parameter sets, defined in RFC 4357
 */

#include <openssl/objects.h>
#include <ctype.h>
#include <gost/errors.h>
#include "ec_local.h"

# define PARAMSET_END \
    { NID_undef, NULL, NULL, NULL, NULL, NULL, NULL, NULL }

/* Parameters of GOST 34.10 */
static R3410_ec_params gost_paramset_2001[] = {
    /* 1.2.643.2.2.35.0 */
    {
        NID_id_GostR3410_2001_TestParamSet,
        "7",                                                                /* a */
        "5FBFF498AA938CE739B8E022FBAFEF40563F6E6A3472FC2A514C0CE9DAE23B7E", /* b */
        "8000000000000000000000000000000000000000000000000000000000000431", /* p */
        "8000000000000000000000000000000150FE8A1892976154C59CFC193ACCF5B3", /* q */
        "2",                                                                /* x */
        "08E2A8A0E65147D4BD6316030E16D19C85C97F0A9CA267122B96ABBCEA7E8FC8", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.2.2.35.1 */
    {
        NID_id_GostR3410_2001_CryptoPro_A_ParamSet,
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94", /* a */
        "a6",                                                               /* b */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97", /* p */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893", /* q */
        "1",                                                                /* x */
        "8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.2.2.35.2 */
    {
        NID_id_GostR3410_2001_CryptoPro_B_ParamSet,
        "8000000000000000000000000000000000000000000000000000000000000C96", /* a */
        "3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B", /* b */
        "8000000000000000000000000000000000000000000000000000000000000C99", /* p */
        "800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F", /* q */
        "1",                                                                /* x */
        "3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.2.2.35.3 */
    {
        NID_id_GostR3410_2001_CryptoPro_C_ParamSet,
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D7598", /* a */
        "805a",                                                             /* b */
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B", /* p */
        "9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9", /* q */
        "0",                                                                /* x */
        "41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.2.2.36.0 */
    {
        NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet,
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94", /* a */
        "a6",                                                               /* b */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97", /* p */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893", /* q */
        "1",                                                                /* x */
        "8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.2.2.36.1 */
    {
        NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet,
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D7598", /* a */
        "805a",                                                             /* b */
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B", /* p */
        "9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9", /* q */
        "0",                                                                /* x */
        "41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67", /* y */
        "1"                                                                 /* cofactor */
    },
    PARAMSET_END
};    
  
/* Parameters of GOST 34.10-2012-256 */
static R3410_ec_params gost_paramset_2012_256[] = {
    /* 1.2.643.7.1.2.1.1.1 Edvards */
    {
        NID_id_tc26_gost_3410_2012_256_paramSetA,
        "C2173F1513981673AF4892C23035A27CE25E2013BF95AA33B22C656F277E7335", /* a */
        "295F9BAE7428ED9CCC20E7C359A9D41A22FCCD9108E17BF7BA9337A6F8AE9513", /* b */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97", /* p */
        "400000000000000000000000000000000FD8CDDFC87B6635C115AF556C360C67", /* q */
        "91E38443A5E82C0D880923425712B2BB658B9196932E02C78B2582FE742DAA28", /* x */
        "32879423AB1A0375895786C4BB46E9565FDE0B5344766740AF268ADB32322E5C", /* y */
        "4"                                                                 /* cofactor */
    },
    /* 1.2.643.7.1.2.1.1.2 */
    {
        NID_id_tc26_gost_3410_2012_256_paramSetB,
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD94", /* a */
        "a6",                                                               /* b */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFD97", /* p */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893", /* q */
        "1",                                                                /* x */
        "8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.7.1.2.1.1.3 */
    {
        NID_id_tc26_gost_3410_2012_256_paramSetC,
        "8000000000000000000000000000000000000000000000000000000000000C96", /* a */
        "3E1AF419A269A5F866A7D3C25C3DF80AE979259373FF2B182F49D4CE7E1BBC8B", /* b */
        "8000000000000000000000000000000000000000000000000000000000000C99", /* p */
        "800000000000000000000000000000015F700CFFF1A624E5E497161BCC8A198F", /* q */
        "1",                                                                /* x */
        "3FA8124359F96680B83D1C3EB2C070E5C545C9858D03ECFB744BF8D717717EFC", /* y */
        "1"                                                                 /* cofactor */
    },
    /* 1.2.643.7.1.2.1.1.4 */
    {
        NID_id_tc26_gost_3410_2012_256_paramSetD,
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D7598", /* a */
        "805a",                                                             /* b */
        "9B9F605F5A858107AB1EC85E6B41C8AACF846E86789051D37998F7B9022D759B", /* p */
        "9B9F605F5A858107AB1EC85E6B41C8AA582CA3511EDDFB74F02F3A6598980BB9", /* q */
        "0",                                                                /* x */
        "41ECE55743711A8C3CBF3783CD08C0EE4D4DC440D4641A8F366E550DFDB3BB67", /* y */
        "1"                                                                 /* cofactor */
    },
    PARAMSET_END
};
    
/* Parameters of GOST 34.10-2012-512 */
static R3410_ec_params gost_paramset_2012_512[] = {
    /* 1.2.643.7.1.2.1.2.0 */
    {
        NID_id_tc26_gost_3410_2012_512_paramSetTest,
        /* a */
        "7",
        /* b */
        "1CFF0806A31116DA29D8CFA54E57EB748BC5F377E49400FDD788B649ECA1AC43"
        "61834013B2AD7322480A89CA58E0CF74BC9E540C2ADD6897FAD0A3084F302ADC",
        /* p */
        "4531ACD1FE0023C7550D267B6B2FEE80922B14B2FFB90F04D4EB7C09B5D2D15D"
        "F1D852741AF4704A0458047E80E4546D35B8336FAC224DD81664BBF528BE6373",
        /* q */
        "4531ACD1FE0023C7550D267B6B2FEE80922B14B2FFB90F04D4EB7C09B5D2D15D"
        "A82F2D7ECB1DBAC719905C5EECC423F1D86E25EDBE23C595D644AAF187E6E6DF",
        /* x */
        "24D19CC64572EE30F396BF6EBBFD7A6C5213B3B3D7057CC825F91093A68CD762"
        "FD60611262CD838DC6B60AA7EEE804E28BC849977FAC33B4B530F1B120248A9A",
        /* y */
        "2BB312A43BD2CE6E0D020613C857ACDDCFBF061E91E5F2C3F32447C259F39B2C"
        "83AB156D77F1496BF7EB3351E1EE4E43DC1A18B91B24640B6DBB92CB1ADD371E",
        /* cofactor */
        "1"
    },
    /* 1.2.643.7.1.2.1.2.1 */
    {
        NID_id_tc26_gost_3410_2012_512_paramSetA,
        /* a */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC4",
        /* b */
        "E8C2505DEDFC86DDC1BD0B2B6667F1DA34B82574761CB0E879BD081CFD0B6265"
        "EE3CB090F30D27614CB4574010DA90DD862EF9D4EBEE4761503190785A71C760",
        /* p */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7",
        /* q */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "27E69532F48D89116FF22B8D4E0560609B4B38ABFAD2B85DCACDB1411F10B275",
        /* x */
        "3",
        /* y */
        "7503CFE87A836AE3A61B8816E25450E6CE5E1C93ACF1ABC1778064FDCBEFA921"
        "DF1626BE4FD036E93D75E6A50E3A41E98028FE5FC235F5B889A589CB5215F2A4",
        /* cofactor */
        "1"
    },
    /* 1.2.643.7.1.2.1.2.2 */
    {
        NID_id_tc26_gost_3410_2012_512_paramSetB,
        /* a */
        "8000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000006C",
        /* b */
        "687D1B459DC841457E3E06CF6F5E2517B97C7D614AF138BCBF85DC806C4B289F"
        "3E965D2DB1416D217F8B276FAD1AB69C50F78BEE1FA3106EFB8CCBC7C5140116",
        /* p */
        "8000000000000000000000000000000000000000000000000000000000000000"
        "000000000000000000000000000000000000000000000000000000000000006F",
        /* q */
        "8000000000000000000000000000000000000000000000000000000000000001"
        "49A1EC142565A545ACFDB77BD9D40CFA8B996712101BEA0EC6346C54374F25BD",
        /* x */
        "2",
        /* y */
        "1A8F7EDA389B094C2C071E3647A8940F3C123B697578C213BE6DD9E6C8EC7335"
        "DCB228FD1EDF4A39152CBCAAF8C0398828041055F94CEEEC7E21340780FE41BD",
        /* cofactor */
        "1"
    },
    /* 1.2.643.7.1.2.1.2.3 Edvards */
    {
        NID_id_tc26_gost_3410_2012_512_paramSetC,
        /* a */
        "DC9203E514A721875485A529D2C722FB187BC8980EB866644DE41C68E1430645"
        "46E861C0E2C9EDD92ADE71F46FCF50FF2AD97F951FDA9F2A2EB6546F39689BD3",
        /* b */
        "B4C4EE28CEBC6C2C8AC12952CF37F16AC7EFB6A9F69F4B57FFDA2E4F0DE5ADE0"
        "38CBC2FFF719D2C18DE0284B8BFEF3B52B8CC7A5F5BF0A3C8D2319A5312557E1",
        /* p */
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFDC7",
        /* q */
        "3FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
        "C98CDBA46506AB004C33A9FF5147502CC8EDA9E7A769A12694623CEF47F023ED",
        /* x */
        "E2E31EDFC23DE7BDEBE241CE593EF5DE2295B7A9CBAEF021D385F7074CEA043A"
        "A27272A7AE602BF2A7B9033DB9ED3610C6FB85487EAE97AAC5BC7928C1950148",
        /* y */
        "F5CE40D95B5EB899ABBCCFF5911CB8577939804D6527378B8C108C3D2090FF9B"
        "E18E2D33E3021ED2EF32D85822423B6304F726AA854BAE07D0396E9A9ADDC40F",
        /* cofactor */
        "4"
    },
    PARAMSET_END
};

static const R3410_ec_params *find_paramset(int nid, const R3410_ec_params *list)
{
    while (list->nid != NID_undef) {
        if (list->nid == nid) {
            return list;
        }
        list++;
    }
    return NULL;
}

static int paramset_str_to_nid_2001(const char *value)
{
    int nid = NID_undef;
    switch (strlen(value)) {
    case 1:
        /* single character */
        switch (toupper((unsigned char)*value)) {
        case 'A':
            return NID_id_GostR3410_2001_CryptoPro_A_ParamSet;
        case 'B':       
            return NID_id_GostR3410_2001_CryptoPro_B_ParamSet;
        case 'C':
            return NID_id_GostR3410_2001_CryptoPro_C_ParamSet;
        case '0':
            return NID_id_GostR3410_2001_TestParamSet;
        default:
            return NID_undef;
        }
    case 2:
        if (toupper((unsigned char)value[0]) == 'X') {
            switch (toupper((unsigned char)value[1])) {
            case 'A':
                return NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet;
            case 'B':
                return NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet;
            default:
                return NID_undef;
            }
        }
        break;
    }

    nid = OBJ_txt2nid(value);
    if (nid == NID_undef)
        return NID_undef;

    /* check for supported nid */
    if (find_paramset(nid, gost_paramset_2001) == NULL) {
        return NID_undef;
    }

    return nid;
}

static int paramset_str_to_nid_2012_256(const char *value)
{
    int nid = NID_undef;
    switch (strlen(value)) {
    case 1:
        /* single character */
        switch (toupper((unsigned char)*value)) {
        case 'A':
            return NID_id_GostR3410_2001_CryptoPro_A_ParamSet;
        case 'B':       
            return NID_id_GostR3410_2001_CryptoPro_B_ParamSet;
        case 'C':
            return NID_id_GostR3410_2001_CryptoPro_C_ParamSet;
        case '0':
            return NID_id_GostR3410_2001_TestParamSet;
        default:
            return NID_undef;
        }
    case 2:
        if (toupper((unsigned char)value[0]) == 'X') {
            switch (toupper((unsigned char)value[1])) {
            case 'A':
                return NID_id_GostR3410_2001_CryptoPro_XchA_ParamSet;
            case 'B':
                return NID_id_GostR3410_2001_CryptoPro_XchB_ParamSet;
            default:
                return NID_undef;
            }
        }
        break;
    case 3:
        if ((toupper((unsigned char)value[0]) == 'T')
            && (toupper((unsigned char)value[1]) == 'C')) {
            switch (toupper((unsigned char)value[2])) {
            case 'A':
                return NID_id_tc26_gost_3410_2012_256_paramSetA;
            case 'B':
                return NID_id_tc26_gost_3410_2012_256_paramSetB;
            case 'C':
                return NID_id_tc26_gost_3410_2012_256_paramSetC;
            case 'D':
                return NID_id_tc26_gost_3410_2012_256_paramSetD;
            default:
                return NID_undef;
            }
            break;
        }
    }

    nid = OBJ_txt2nid(value);
    if (nid == NID_undef)
        return NID_undef;

    /* check for supported nid */
    if (find_paramset(nid, gost_paramset_2012_256) == NULL &&
        find_paramset(nid, gost_paramset_2001) == NULL) {
        return NID_undef;
    }

    return nid;
}

static int paramset_str_to_nid_2012_512(const char *value)
{
    int nid = NID_undef;
    switch (strlen(value)) {
    case 1:
        /* single character */
        switch (toupper((unsigned char)*value)) {
        case 'A':
            return NID_id_tc26_gost_3410_2012_512_paramSetA;
        case 'B':       
            return NID_id_tc26_gost_3410_2012_512_paramSetB;
        case 'C':
            return NID_id_tc26_gost_3410_2012_512_paramSetC;
        default:
            return NID_undef;
        }
    }

    nid = OBJ_txt2nid(value);
    if (nid == NID_undef)
        return NID_undef;

    /* check for supported nid */
    if (find_paramset(nid, gost_paramset_2012_512) == NULL) {
        return NID_undef;
    }

    return nid;
}

int gost_paramset_str_to_nid(int key_type, const char *value)
{
    if (value == NULL)
        return NID_undef;

    switch (key_type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return paramset_str_to_nid_2001(value);
    case NID_id_GostR3410_2012_256:
        return paramset_str_to_nid_2012_256(value);
    case NID_id_GostR3410_2012_512:
        return paramset_str_to_nid_2012_512(value);
    }

    return NID_undef;
}

int gost_paramset_check(int nid, int key_type)
{
    switch (key_type) {
    case NID_id_GostR3410_2001:
    case NID_id_GostR3410_2001DH:
        return find_paramset(nid, gost_paramset_2001) != NULL;
    case NID_id_GostR3410_2012_256:
        return find_paramset(nid, gost_paramset_2012_256) != NULL ||
               find_paramset(nid, gost_paramset_2001) != NULL;
    case NID_id_GostR3410_2012_512:
        return find_paramset(nid, gost_paramset_2012_512) != NULL;
    }

    return 0;
}

/* groups cache api*/

static GROUP_NODE *GOST_GROUPS_new_node(const R3410_ec_params *paramset) {
     GROUP_NODE *node = OPENSSL_zalloc(sizeof(GROUP_NODE));
    if (node == NULL) {
        return NULL;
    }
    node->group = ec_group_create(paramset);
    if (node->group == NULL) {
        OPENSSL_free(node);
        return NULL;
    }
    return node;
}


static int GOST_GROUPS_load(GOST_GROUPS *ctx, const R3410_ec_params *paramset)
{
    if (ctx == NULL || paramset == NULL)
        return 0;

    while (paramset->nid != NID_undef) {
        GROUP_NODE *data = GOST_GROUPS_new_node(paramset);
        if (data == NULL) {
            return OSSL_ERR;
        }
        data->next = ctx->groups;
        ctx->groups = data;
        ctx->count++;
        paramset++;
    }

    return OSSL_OK;
}

GOST_GROUPS *GOST_GROUPS_init()
{
    GOST_GROUPS *ctx;

    ctx = OPENSSL_zalloc(sizeof(*ctx));
    if (ctx == NULL) {
        return NULL;
    }

    if (!GOST_GROUPS_load(ctx, gost_paramset_2001) ||
        !GOST_GROUPS_load(ctx, gost_paramset_2012_256) ||
        !GOST_GROUPS_load(ctx, gost_paramset_2012_512)) {
        /* cleanup groups data */
        GOST_GROUPS_cleanup(ctx);
        return NULL;
    }
    return ctx;
}

void GOST_GROUPS_cleanup(GOST_GROUPS *ctx)
{
    if (ctx != NULL) {
         GROUP_NODE *node = ctx->groups;

         while (node != NULL) {
            GROUP_NODE *next = node->next;
            EC_GROUP_free(node->group);
            OPENSSL_free(node);
            node = next;
         }

        OPENSSL_free(ctx);
    }
}

const EC_GROUP *GOST_GROUPS_find(const GOST_GROUPS *ctx, int nid)
{
    GROUP_NODE *list;
    if (ctx == NULL)
        return NULL;

    list = ctx->groups;
    while (list != NULL) {
        if (list->group != NULL && 
            EC_GROUP_get_curve_name(list->group) == nid) {
            return list->group;
        }
        list = list->next;
    }
    return NULL;
}

