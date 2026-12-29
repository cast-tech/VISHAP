/*
 * Repo: FFmpeg
 * Commit: abcdd3aed7c9c1759fcd54b287b1f7a48067822f
 * CVE: none
 * Original file: libavformat/mov.c (functions mov_read_infe, mov_read_iinf)
 *
 * BEFORE (vulnerable): a single mutable MOVContext field c->cur_item_id is
 * used as the array index into c->heif_item[], reset to 0 at the top of
 * mov_read_iinf() and incremented inside mov_read_infe() once per call.
 * Because this shared counter is independent of the loop index and can
 * drift out of sync with the validated entry_count/array size,
 * c->heif_item[c->cur_item_id] can be written out of the array's allocated
 * bounds.
 */
#include <stdint.h>

#define MAX_HEIF_ITEMS 32
#define MKTAG(a,b,c,d) ((a) | (b)<<8 | (c)<<16 | (unsigned)(d)<<24)

typedef struct AVBPrint { int dummy; } AVBPrint;
typedef struct AVIOContext AVIOContext;

typedef struct HEIFItem {
    char *name;
    int item_id;
    uint32_t type;
} HEIFItem;

typedef struct MOVContext {
    HEIFItem heif_item[MAX_HEIF_ITEMS];
    int cur_item_id;
    int nb_heif_item;
} MOVContext;

typedef struct MOVAtom {
    int64_t size;
    uint32_t type;
} MOVAtom;

#define FFMAX(a,b) ((a) > (b) ? (a) : (b))

void av_bprint_finalize(AVBPrint *buf, char **out);
int heif_add_stream(MOVContext *c, HEIFItem *item);
uint32_t avio_rb32(AVIOContext *pb);
uint32_t avio_rl32(AVIOContext *pb);

static int mov_read_infe(MOVContext *c, AVIOContext *pb, MOVAtom atom)
{
    AVBPrint item_name;
    int ret = 1;
    int item_id = 0;
    uint32_t item_type = 0;

    if (ret)
        av_bprint_finalize(&item_name, &c->heif_item[c->cur_item_id].name);
    c->heif_item[c->cur_item_id].item_id = item_id;
    c->heif_item[c->cur_item_id].type    = item_type;

    switch (item_type) {
    case MKTAG('a','v','0','1'):
    case MKTAG('h','v','c','1'):
        ret = heif_add_stream(c, &c->heif_item[c->cur_item_id]);
        if (ret < 0)
            return ret;
        break;
    }

    c->cur_item_id++;

    return 0;
}

static int mov_read_iinf(MOVContext *c, AVIOContext *pb, int entry_count)
{
    c->nb_heif_item = FFMAX(c->nb_heif_item, entry_count);
    c->cur_item_id = 0;

    for (int i = 0; i < entry_count; i++) {
        MOVAtom infe;
        int ret;

        infe.size = avio_rb32(pb) - 8;
        infe.type = avio_rl32(pb);
        ret = mov_read_infe(c, pb, infe);
        if (ret < 0)
            return ret;
    }
    return 0;
}
