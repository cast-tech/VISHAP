/*
 * Repo: openssl
 * Commit: 16ed7ee1ea06a5928ca15399056c01bf65268202
 * CVE: none (UndefinedBehaviorSanitizer finding)
 * Original file: providers/implementations/keymgmt/ml_kem_kmgmt.c
 * Original context: ossl_ml_kem_<bits>_keymgmt_functions[] OSSL_DISPATCH table
 *
 * Bug: ossl_ml_kem_key_free has signature void (*)(ML_KEM_KEY *), but it was
 * registered directly as the OSSL_FUNC_KEYMGMT_FREE entry in an
 * OSSL_DISPATCH table whose FREE slot is invoked through a void (*)(void *)
 * function-pointer type. Calling a function through a pointer whose type
 * does not match the function's actual defined type is undefined behavior
 * in C.
 *
 * NOTE: this is a function-pointer-signature dispatch-table mismatch, a
 * different flavor of CWE-762 than the "allocated with one family, freed
 * with the incompatible one" pattern c_cwe762_mismatched_memory_management.sc
 * is built to detect (malloc/new vs. delete/free tracking) - it is included
 * here per the source markdown for documentation completeness, but is NOT
 * expected to be flagged by that specific checker (no malloc/new allocation
 * site or delete/free call exists in this snippet at all; the mismatch is a
 * calling-convention/type violation on a function pointer, not a
 * deallocator-family mismatch on a heap object).
 */

typedef struct ML_KEM_KEY ML_KEM_KEY;
typedef void (*OSSL_FUNC)(void);

typedef struct OSSL_DISPATCH OSSL_DISPATCH;
struct OSSL_DISPATCH {
    int function_id;
    OSSL_FUNC function;
};

static void ossl_ml_kem_key_free(ML_KEM_KEY *key);
static void *ml_kem_512_new(void *provctx);
static int ml_kem_get_params(void *key, void *params);

/* --- BEFORE (vulnerable) snippet begins --- */
const OSSL_DISPATCH ossl_ml_kem_512_keymgmt_functions[] = {
    { 1 /* OSSL_FUNC_KEYMGMT_NEW */, (OSSL_FUNC)ml_kem_512_new },
    { 2 /* OSSL_FUNC_KEYMGMT_FREE */, (OSSL_FUNC)ossl_ml_kem_key_free },
    { 3 /* OSSL_FUNC_KEYMGMT_GET_PARAMS */, (OSSL_FUNC)ml_kem_get_params },
};
/* --- BEFORE (vulnerable) snippet ends --- */
