/*
 * Source: FFmpeg
 * Commit: 9e30870fa2e117b6c9213bbea2ad88bc88088cc3
 * CVE: none
 * Original file: libavformat/hls.c (BEFORE / vulnerable hls_read_header())
 *
 * Bug: the local `seg` (current HLS segment pointer, from
 * current_segment(pls)) was computed once early on and then reused across
 * several later checks, even though intervening code could
 * invalidate/replace the underlying segment list, leaving `seg` pointing at
 * a freed/stale struct segment.
 *
 * NOTE: the real function is large with many intervening statements between
 * each use of `seg`; this fragment reconstructs a minimal 3-use skeleton
 * (matching the historical fix's 3 re-fetch sites) with a stand-in
 * `reload_playlist()` call representing whatever intervening code
 * invalidates the segment list, preserving the "captured once, used stale
 * later" shape.
 */

typedef struct segment {
    int key_type;
} segment;

typedef struct HLSAudioSetupInfo {
    int codec_id;
} HLSAudioSetupInfo;

typedef struct playlist {
    int is_id3_timestamped;
    int n_renditions;
    HLSAudioSetupInfo audio_setup_info;
} playlist;

segment *current_segment(playlist *pls);
void reload_playlist(playlist *pls); /* may free/replace pls's segment list */
int ff_hls_senc_parse_audio_setup_info(playlist *pls, segment *seg);

int hls_read_header_fragment(playlist *pls)
{
    segment *seg = current_segment(pls);
    int ret = 0;

    if (seg && seg->key_type == 1 /* KEY_SAMPLE_AES */ &&
        pls->is_id3_timestamped &&
        pls->audio_setup_info.codec_id != -1 /* AV_CODEC_ID_NONE */) {
        /* ... */
    }

    reload_playlist(pls); /* invalidates the segment list `seg` came from */

    if (seg && seg->key_type == 1) { /* UAF: seg may be stale here */
        /* ... */
    }

    reload_playlist(pls);

    if (pls->is_id3_timestamped || pls->n_renditions > 0) {
        if (seg && seg->key_type == 1) /* UAF: seg still stale */
            ret = ff_hls_senc_parse_audio_setup_info(pls, seg);
    }

    return ret;
}
