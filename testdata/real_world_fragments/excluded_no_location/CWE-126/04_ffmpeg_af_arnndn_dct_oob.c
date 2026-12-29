/*
 * Repo: FFmpeg
 * Commit: e38b5d15bd93585f96c75e31e2dd1e1fe9294d05
 * CVE: none
 * Original file: libavfilter/af_arnndn.c (RNN denoise filter, dct() caller)
 *
 * BEFORE (vulnerable): dct() processes its input in groups of 4 (vectorized)
 * and reads up to FFALIGN(NB_BANDS, 4) elements, but Exp/Ly are only sized
 * for exactly NB_BANDS elements. Whenever NB_BANDS is not a multiple of 4,
 * dct() reads past the end of these stack arrays.
 */
#include <math.h>

#define NB_BANDS 22
#define WINDOW_SIZE 480
#define PITCH_BUF_SIZE 960
#define FFALIGN(x, a) (((x)+(a)-1)&~((a)-1))
#define LOCAL_ALIGNED_32(type, name, size) type name size

typedef struct { float re, im; } AVComplexFloat;
typedef struct DenoiseState DenoiseState;

/* dct() itself lives elsewhere; only its calling convention (it reads
 * FFALIGN(NB_BANDS,4) elements from its input) matters for this bug. */
void dct(DenoiseState *s, float *out, const float *in);

static void compute_frame_features(DenoiseState *s)
{
    AVComplexFloat P[WINDOW_SIZE];
    float x[480];
    float Ex[NB_BANDS], Ep[NB_BANDS];
    LOCAL_ALIGNED_32(float, Exp, [NB_BANDS]);
    LOCAL_ALIGNED_32(float, Ly, [NB_BANDS]);
    LOCAL_ALIGNED_32(float, p, [WINDOW_SIZE]);
    float pitch_buf[PITCH_BUF_SIZE>>1];
    float tmp[NB_BANDS];
    float features[NB_BANDS];

    for (int i = 0; i < NB_BANDS; i++)
        Exp[i] = Exp[i] / sqrtf(.001f+Ex[i]*Ep[i]);

    dct(s, tmp, Exp);
    dct(s, features, Ly);

    (void)P; (void)x; (void)p; (void)pitch_buf;
}
