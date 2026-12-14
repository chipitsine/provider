# ECCKiila point multiplication backends

The `ecp_<curve>.c` files in this directory are **generated code — do not
edit them by hand.** They provide fast, constant-time scalar point
multiplication for the GOST R 34.10-2001/2012 curves; the rest of the
provider reaches them only through `gost_ec_point_mul()`
(`source/ec/sign.c`); their prototypes are in `../ec_local.h`.

## Where they come from

| | |
|---|---|
| Generator | [ECCKiila](https://gitlab.com/nisec/ecckiila) (NISEC, Tampere University), MIT license |
| Field arithmetic | [fiat-crypto](https://github.com/mit-plv/fiat-crypto) (formally verified), MIT license |
| Taken from | [gost-engine](https://github.com/gost-engine/engine), branch `master`, repository root |
| Last upstream change | gost-engine commit `c5ec386` (2021-08-09), files byte-identical to `master` as of 2026-09-26 |
| Paper | *ECCKiila: …*, [arXiv:2007.11481](https://arxiv.org/abs/2007.11481) |

ECCKiila has a gost-engine output target: the files here are exactly that
output as committed to gost-engine. gost-engine itself has no generator
scripts; its history for these files is:

- `bc34620` 2020-07-03 GOST ECC optimizations (initial import)
- `409a1c2` 2020-07-10 GOST EC armv7 aarch64 fixes
- `259301a` 2020-07-23 Edwards map fix
- `35d2c61` 2020-08-20 [ecp] validation with coverity (regenerated with
  fiat-crypto `--use-value-barrier`)
- `c5ec386` 2021-08-09 push VKO cofactor clearing into ECCKiila

## Updating

Preferred: copy the files unchanged from gost-engine `master`, then build and
run the full test suite (`test_sign`, `test_derive`, `test_curves`, TLS, CMS):

```sh
for f in source/ec/ecckiila/ecp_*.c; do
    curl -fsSL -o "$f" \
        "https://raw.githubusercontent.com/gost-engine/engine/master/$(basename "$f")"
done
```

Alternatively regenerate with ECCKiila itself (Python 3 + Mako, clang,
see its README); fiat-crypto (Coq) is only needed to add curves or change
the field arithmetic. A fix needed here should go to ECCKiila or
gost-engine, otherwise it is lost on the next update.

## Contents of each file

- `#if __SIZEOF_INT128__` 64-bit implementation, `#else` 32-bit one
- fiat-crypto field arithmetic (Montgomery form), constant-time selection
- precomputed table of generator multiples (`lut_cmb`, comb method)
- point formulas: twisted Edwards for the cofactor-4 curves
  (`tc26_gost_3410_2012_256_paramSetA`, `tc26_gost_3410_2012_512_paramSetC`),
  Weierstrass for the others
- `fixed_smul_cmb` (n*G), `var_smul_rwnaf` (m*Q, multiplies by the cofactor),
  `var_smul_wnaf_two` (n*G + m*Q, variable time)
- OpenSSL glue at the end: `point_mul_g_<curve>`, `point_mul_<curve>`,
  `point_mul_two_<curve>` (see `../ec_local.h`)

Curve NIDs that share a curve (e.g. CryptoPro-A, XchA and
tc26-256-paramSetB) are mapped to one backend in `gost_ec_point_mul()`.
