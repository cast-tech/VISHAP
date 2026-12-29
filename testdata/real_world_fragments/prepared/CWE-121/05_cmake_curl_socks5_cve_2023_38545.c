/*
 * Repo: cmake (vendored copy: Utilities/cmcurl)
 * Commit: 701f52670f55830fbf0e592ffe5600a69889be8b
 *         (backport of upstream curl commit fb4415d8ae)
 * CVE: CVE-2023-38545
 * Original file: Utilities/cmcurl/lib/socks.c
 * Original function: do_SOCKS5()
 *
 * Bug: do_SOCKS5() is a state machine re-entered across multiple calls as
 * an async SOCKS5 handshake progresses. In the CONNECT_SOCKS_INIT step, an
 * over-long (>255 byte) hostname forces socks5_resolve_local = TRUE for
 * THAT call only, because socks5_resolve_local is a plain stack local
 * recomputed at the top of every call. When the state machine is re-entered
 * later for CONNECT_RESOLVE_REMOTE, socks5_resolve_local is recomputed
 * fresh (ignoring the earlier override) and the "resolve remotely" branch
 * runs memcpy() of the full, still-oversized hostname into socksreq, which
 * aliases curl's fixed-size internal buffer -- a heap buffer overflow.
 *
 * This fragment reconstructs the minimal two-call shape needed to
 * reproduce the bug faithfully: state persisted only in `sx->state`, with
 * `socks5_resolve_local` recomputed locally in each call exactly as in the
 * original, and the two vulnerable code blocks preserved near-verbatim.
 */
#include <cstddef>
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

/* Fixed-size request buffer aliasing curl's data->state.buffer in the
   original; kept deliberately small here to make the overflow obvious. */
#define SOCKSREQ_SIZE 32
static unsigned char socksreq[SOCKSREQ_SIZE];

/* proxytype is only known to be SOCKS5 in this simplified fragment. */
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
      /* RFC1928 chapter 5 specifies max 255 chars for domain name in packet */
      if (!socks5_resolve_local && hostname_len > 255) {
        /* Only takes effect for THIS call; lost once do_SOCKS5() returns
           and is re-entered later for CONNECT_RESOLVE_REMOTE. */
        socks5_resolve_local = TRUE;
      }
      sx->state = CONNECT_RESOLVE_REMOTE;
      return 0; /* yield; caller re-invokes later */

    case CONNECT_RESOLVE_REMOTE:
      len = 0;
      socksreq[len++] = 5; /* version (SOCKS5) */
      socksreq[len++] = 1; /* connect */
      socksreq[len++] = 0; /* must be zero */

      if (!socks5_resolve_local) {
        /* socks5_resolve_local was recomputed fresh above and no longer
           reflects the >255-byte-hostname override from CONNECT_SOCKS_INIT,
           so this branch is taken even for an over-long hostname. */
        socksreq[len++] = 3;
        socksreq[len++] = (char)hostname_len; /* one byte address length */
        memcpy(&socksreq[len], sx->hostname, hostname_len); /* overflow */
        len += (int)hostname_len;
      }
      sx->state = CONNECT_REQ_SEND;
      return len;

    default:
      return 0;
  }
  /* --- BEFORE (vulnerable) snippet ends --- */
}

int reproduce_cve_2023_38545(char const* long_hostname)
{
  struct SOCKS5_ctx sx;
  sx.state = CONNECT_SOCKS_INIT;
  sx.hostname = long_hostname; /* attacker/redirect-controlled, > SOCKSREQ_SIZE */

  do_SOCKS5(&sx);                 /* step 1: sets local override, discarded */
  return do_SOCKS5(&sx);          /* step 2: overflow via memcpy above */
}
