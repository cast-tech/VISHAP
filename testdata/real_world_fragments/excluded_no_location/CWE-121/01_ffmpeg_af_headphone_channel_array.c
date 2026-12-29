/*
 * Repo: FFmpeg
 * Commit: 4ec5d6896d2396f6a9f3dd558e393eeacc22dd6f
 * CVE: none
 * Original file: libavfilter/af_headphone.c
 *
 * BEFORE (vulnerable): headphone_convolute() keeps a stack array of one
 * float* per audio channel sized for a maximum of 16 channels
 * (float *buffer[16]), but the filter supports up to 64 channels. The
 * loop `for (l = 0; l < in_channels; l++) buffer[l] = ...` writes past
 * the end of the stack array whenever in_channels > 16.
 *
 * Minimal opaque stubs added below only for the fields this fragment
 * actually touches (AVFilterContext->priv, HeadphoneContext's three
 * scalar fields, ThreadData's pointer-array fields, AVFrame's data[]/
 * channels). No fix applied - buffer[16] is left undersized exactly as
 * in the vulnerable revision.
 */

typedef struct AVFilterContext {
    void *priv;
} AVFilterContext;

typedef struct HeadphoneContext {
    int ir_len;
    int air_len;
    int buffer_length;
} HeadphoneContext;

typedef struct AVFrame {
    void *data[8];
    int channels;
} AVFrame;

typedef struct ThreadData {
    AVFrame *in;
    AVFrame *out;
    int *write;
    const int **delay;
    const float **ir;
    int *n_clippings;
    float **ringbuffer;
    float **temp_src;
} ThreadData;

static int headphone_convolute(AVFilterContext *ctx, void *arg, int jobnr, int nb_jobs)
{
    HeadphoneContext *s = ctx->priv;
    ThreadData *td = arg;
    AVFrame *in = td->in, *out = td->out;
    int offset = jobnr;
    int *write = &td->write[jobnr];
    const int *const delay = td->delay[jobnr];
    const float *const ir = td->ir[jobnr];
    int *n_clippings = &td->n_clippings[jobnr];
    float *ringbuffer = td->ringbuffer[jobnr];
    float *temp_src = td->temp_src[jobnr];
    const int ir_len = s->ir_len;
    const int air_len = s->air_len;
    const float *src = (const float *)in->data[0];
    float *dst = (float *)out->data[0];
    const int in_channels = in->channels;
    const int buffer_length = s->buffer_length;
    const unsigned int modulo = (unsigned int)buffer_length - 1;
    float *buffer[16];
    int wr = *write;
    int read;
    int i, l;

    dst += offset;
    for (l = 0; l < in_channels; l++) {
        buffer[l] = ringbuffer + l * buffer_length;
    }

    return 0;
}
