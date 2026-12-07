/* HLS master playlist parser: handle_hls_master_playlist() (EXT-X-STREAM-INF / EXT-X-MEDIA
 * attributes, extend_url), a walk over the parsed variants/renditions as main()'s -b selection
 * does, and master_playlist_cleanup(). */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fz_global_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *bases[] = {
        "dir/sub/master.m3u8", "http://example.invalid/a/b/master.m3u8?x=1",
        "https://example.invalid/master.m3u8", "master.m3u8",
    };
    if (size < 1) return -1;
    fz_init_args();
    hls_master_playlist_t ma;
    memset(&ma, 0, sizeof(ma));
    ma.source = fz_strndup(data + 1, size - 1);
    ma.url = strdup(bases[data[0] & 3]);
    ma.orig_url = strdup(ma.url);
    if (get_playlist_type(ma.source) == MASTER_PLAYLIST) {
        if (handle_hls_master_playlist(&ma) == 0) {
            /* main(): -b picks the highest bitrate; -W/-H sscanf the resolution. */
            unsigned long acc = 0;
            for (hls_media_playlist_t *me = ma.media_playlist; me; me = me->next) {
                int w = 0, h = 0;
                acc += me->bitrate + strlen(me->url);
                if (me->resolution && sscanf(me->resolution, "%dx%d", &w, &h) == 2) acc += w + h;
                if (me->codecs) acc += strlen(me->codecs);
                if (me->audio_grp) acc += strlen(me->audio_grp);
            }
            for (hls_audio_t *a = ma.audio; a; a = a->next) {
                acc += a->is_default;
                if (a->url) acc += strlen(a->url);
                if (a->lang) acc += strlen(a->lang);
                if (a->name) acc += strlen(a->name);
                if (a->grp_id) acc += strlen(a->grp_id);
            }
            if (acc == 1) fprintf(stderr, "#");
        }
    }
    master_playlist_cleanup(&ma);
    return 0;
}
