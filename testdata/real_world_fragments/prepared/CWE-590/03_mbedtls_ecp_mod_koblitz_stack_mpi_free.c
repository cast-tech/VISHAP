/*
 * Repo: Mbed-TLS/mbedtls (formerly PolarSSL)
 * Commit: 7dadc2f25990e852f4766a0d3a94bc0b99d02631
 * CVE: CVE-2017-2784
 * Original file: library/ecp_curves.c (ecp_mod_koblitz()), with the
 * actual free happening inside library/bignum.c's mbedtls_mpi_grow()
 * Original function: ecp_mod_koblitz()
 *
 * Bug (per Talos advisory TALOS-2017-0274 and the upstream ChangeLog):
 * ecp_mod_koblitz() declares a local mbedtls_mpi `M` whose backing limb
 * storage is a fixed-size, STACK-allocated array:
 *   mbedtls_mpi_uint Mp[P_KOBLITZ_MAX + P_KOBLITZ_R];
 *   M.p = Mp;
 * `M.p` is a raw pointer field that mbedtls_mpi's generic API code
 * cannot distinguish from a normal heap allocation. The function sized
 * `Mp` for its own, optimal computation, but the subsequent call
 * mbedtls_mpi_mul_mpi(&M, &M, &R) performs a more generic multiplication
 * that can need one MORE limb of storage than `Mp` provides (confirmed
 * only on 64-bit platforms). When that happens, mbedtls_mpi_mul_mpi()
 * calls mbedtls_mpi_grow(&M, ...), which -- exactly like it would for
 * any ordinary, heap-backed mbedtls_mpi -- calls
 * mbedtls_free(X->p) on the too-small buffer before allocating a
 * bigger one. Since X->p (== Mp) is a stack address, this is an invalid
 * free of non-heap memory, reachable remotely by presenting a
 * maliciously crafted secp224k1 x509 certificate for validation
 * (potential RCE on some embedded targets). The fix enlarges the stack
 * array by one limb so this particular growth never needs to happen.
 */
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef unsigned long mbedtls_mpi_uint;
#define ciL sizeof(mbedtls_mpi_uint)

typedef struct { int s; size_t n; mbedtls_mpi_uint *p; } mbedtls_mpi;

#define P_KOBLITZ_MAX 4
#define P_KOBLITZ_R   2

/* real code: library/bignum.c, mbedtls_mpi_grow() -- generic growth
   routine used for every mbedtls_mpi, with no way to know whether X->p
   currently points at heap or stack memory */
static int mbedtls_mpi_grow(mbedtls_mpi *X, size_t nblimbs)
{
    if(X->n < nblimbs) {
        mbedtls_mpi_uint *p = (mbedtls_mpi_uint *)calloc(nblimbs, ciL);
        if(p == NULL)
            return -1;
        if(X->p != NULL) {
            memcpy(p, X->p, X->n * ciL);
            /* --- BEFORE (vulnerable) snippet begins --- */
            free(X->p);
            /* BUG: X->p may be the address of a caller's stack-local
               array (as it is for M.p below), not a heap allocation */
            /* --- BEFORE (vulnerable) snippet ends --- */
        }
        X->p = p;
        X->n = nblimbs;
    }
    return 0;
}

/* Simulates mbedtls_mpi_mul_mpi()'s generic multiplication needing more
   limbs than the caller pre-sized M's buffer for -- exactly the
   discrepancy the real bug relied on. */
static int mbedtls_mpi_mul_mpi(mbedtls_mpi *X, mbedtls_mpi *A, mbedtls_mpi *R)
{
    (void)A;
    return mbedtls_mpi_grow(X, X->n + R->n + 1); /* generic sizing needs one more limb */
}

/* real code: library/ecp_curves.c, ecp_mod_koblitz() (relevant fragment) */
static int ecp_mod_koblitz(mbedtls_mpi *N)
{
    mbedtls_mpi M, R;
    mbedtls_mpi_uint Mp[P_KOBLITZ_MAX + P_KOBLITZ_R]; /* stack-allocated limb storage */
    mbedtls_mpi_uint Rp[2] = {1, 0};

    M.s = 1;
    M.p = Mp; /* M now aliases a stack array, indistinguishable to the
                 generic mbedtls_mpi API from a heap allocation */
    M.n = P_KOBLITZ_MAX;
    R.s = 1; R.p = Rp; R.n = 2;

    memset(Mp, 0, sizeof(Mp));
    memcpy(Mp, N->p, (N->n < M.n ? N->n : M.n) * ciL);

    /* mbedtls_mpi_mul_mpi's generic sizing needs one more limb than Mp
       provides -> mbedtls_mpi_grow -> free(Mp) -> invalid free of a
       stack address */
    return mbedtls_mpi_mul_mpi(&M, &M, &R);
}

void simulate_secp224k1_pubkey_check(void)
{
    mbedtls_mpi_uint Np[4] = {1, 2, 3, 4};
    mbedtls_mpi N;
    N.s = 1; N.p = Np; N.n = 4;

    ecp_mod_koblitz(&N); /* triggers the invalid free of Mp (stack memory) */
}
