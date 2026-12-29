/*
 * Repo: cmake (vendored copy: Utilities/cmcurl)
 * Commit: 701f52670f55830fbf0e592ffe5600a69889be8b
 *         (backport of upstream curl commit fb4415d8ae)
 * CVE: CVE-2023-38545
 * Original file: Utilities/cmcurl/lib/socks.c
 * Original function: do_SOCKS5()
 *
 * Cross-listed with CWE-121/05_cmake_curl_socks5_cve_2023_38545.c (identical
 * fragment): `socksreq` in the real curl code aliases curl's heap-allocated
 * `data->state.buffer`, so curl's own advisory for CVE-2023-38545 classifies
 * this as a heap buffer overflow, even though it is also useful as a
 * cross-call state-loss example. See CWE-121-cmake-additions.md (C5) and
 * CWE-122-cmake-additions.md (C2) for the full write-up.
 *
 * Bug: do_SOCKS5() is a state machine re-entered across multiple calls. An
 * over-long (>255 byte) hostname forces a stack-local
 * `socks5_resolve_local = TRUE` override in the CONNECT_SOCKS_INIT step,
 * but that local is recomputed fresh (losing the override) when the state
 * machine is re-entered later for CONNECT_RESOLVE_REMOTE, so the "resolve
 * remotely" branch runs memcpy() of the full, still-oversized hostname into
 * the fixed-size heap buffer `socksreq`.
 */
#include <cstddef>
#include <cstdlib>
#include <cstring>

#define TRUE 1
#define FALSE 0
typedef int bool_t;

enum SOCKS_STATE
{
  CONNECT_SOCKS_INIT,
  CONNECT_RESOLVE_REMOTE,
  CONNECT_REQ_SEND
};

struct SOCKS5_ctx
{
  enum SOCKS_STATE state;
  char const* hostname;
};

/* Stands in for curl's heap-allocated data->state.buffer. */
#define SOCKSREQ_SIZE 32
static unsigned char* socksreq;

static int is_socks5_proxy(void)
{
  return TRUE;
}

static int do_SOCKS5(struct SOCKS5_ctx* sx)
{
  /* --- BEFORE (vulnerable) snippet begins --- */
  bool_t socks5_resolve_local = is_socks5_proxy() ? TRUE : FALSE;
  const size_t hostname_len = strlen(sx->hostname);
  int len = 0;

  switch (sx->state) {
    case CONNECT_SOCKS_INIT:
      if (!socks5_resolve_local && hostname_len > 255) {
        socks5_resolve_local = TRUE; /* lost across the re-entrant call */
      }
      sx->state = CONNECT_RESOLVE_REMOTE;
      return 0;

    case CONNECT_RESOLVE_REMOTE:
      len = 0;
      socksreq[len++] = 5;
      socksreq[len++] = 1;
      socksreq[len++] = 0;

      if (!socks5_resolve_local) {
        socksreq[len++] = 3;
        socksreq[len++] = (char)hostname_len;
        memcpy(&socksreq[len], sx->hostname, hostname_len); /* heap overflow */
        len += (int)hostname_len;
      }
      sx->state = CONNECT_REQ_SEND;
      return len;

    default:
      return 0;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_cve_2023_38545_heap(char const* long_hostname)
{
  socksreq = (unsigned char*)malloc(SOCKSREQ_SIZE); /* heap allocation */

  struct SOCKS5_ctx sx;
  sx.state = CONNECT_SOCKS_INIT;
  sx.hostname = long_hostname; /* attacker/redirect-controlled, > SOCKSREQ_SIZE */

  do_SOCKS5(&sx);
  int r = do_SOCKS5(&sx); /* overflows the heap block pointed to by socksreq */
  free(socksreq);
  return r;
}
