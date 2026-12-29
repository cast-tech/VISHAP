/*
 * Source: openssl
 * Commit: 9d0dfef70d52d0ea9abfd27699f322ca0f9c6d5b
 * CVE: none
 * Original file: ssl/quic/quic_ackm.c (BEFORE / vulnerable version, function
 * ackm_on_pkts_acked())
 *
 * Bug: apkt->on_acked(apkt->cb_arg) may free apkt itself as a side effect
 * (the callback contract allows this). The code then reads apkt->is_inflight
 * AFTER that call to decide whether to notify the congestion-control method,
 * dereferencing the possibly-just-freed apkt.
 *
 * NOTE: the free happens indirectly through the on_acked() function-pointer
 * callback, not via a literal free()/OPENSSL_free() call visible in this
 * function -- a checker that only tracks direct allocator/free calls may not
 * flag this fragment even though it is a genuine real-world UAF.
 */

typedef struct ossl_ackm_tx_pkt_st OSSL_ACKM_TX_PKT;
struct ossl_ackm_tx_pkt_st {
    unsigned long time;
    unsigned long num_bytes;
    OSSL_ACKM_TX_PKT *anext;
    void (*on_acked)(void *arg); /* may free the OSSL_ACKM_TX_PKT it is called on */
    void *cb_arg;
    int is_inflight;
};

typedef struct ossl_cc_data_st OSSL_CC_DATA;

typedef struct ossl_cc_ack_info_st {
    unsigned long tx_time;
    unsigned long tx_size;
} OSSL_CC_ACK_INFO;

typedef struct ossl_cc_method_st OSSL_CC_METHOD;
struct ossl_cc_method_st {
    void (*on_data_acked)(OSSL_CC_DATA *data, const OSSL_CC_ACK_INFO *ainfo);
};

typedef struct ossl_ackm_st OSSL_ACKM;
struct ossl_ackm_st {
    OSSL_CC_METHOD *cc_method;
    OSSL_CC_DATA *cc_data;
};

void ackm_on_pkts_acked_step(OSSL_ACKM *ackm, OSSL_ACKM_TX_PKT *apkt)
{
    OSSL_CC_ACK_INFO ainfo;
    OSSL_ACKM_TX_PKT *anext;

    ainfo.tx_time = apkt->time;
    ainfo.tx_size = apkt->num_bytes;

    anext = apkt->anext;
    apkt->on_acked(apkt->cb_arg); /* may free apkt */

    if (apkt->is_inflight) /* UAF: apkt may have just been freed above */
        ackm->cc_method->on_data_acked(ackm->cc_data, &ainfo);

    (void)anext;
}
