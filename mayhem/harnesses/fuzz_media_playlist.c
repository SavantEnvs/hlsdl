/* HLS media playlist parser: get_playlist_type() + handle_hls_media_playlist()
 * (media_playlist_get_links, EXT-X-KEY/MAP/BYTERANGE/attribute parsing, extend_url),
 * then print_enc_keys() and cleanup. Byte 0 selects the base URL (local path or http://)
 * so both extend_url() branches are reached. Nothing is downloaded or opened: the 16-byte key
 * (hls_args.key_value, the -K option) is fixed, so fill_key_value() never fetches the
 * input's EXT-X-KEY URI and its static key cache only ever holds this one key value. */
#include "fuzz_common.h"

static uint8_t KEY[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                           0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fz_global_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char *bases[] = {
        "dir/sub/p.m3u8", "http://example.invalid/a/b/p.m3u8?x=1",
        "https://example.invalid/p.m3u8", "p.m3u8",
    };
    if (size < 1) return -1;
    fz_init_args();
    hls_args.key_value = KEY;
    hls_media_playlist_t me;
    memset(&me, 0, sizeof(me));
    me.source = fz_strndup(data + 1, size - 1);
    me.url = strdup(bases[data[0] & 3]);
    me.orig_url = strdup(me.url);
    if (get_playlist_type(me.source) == MEDIA_PLAYLIST) {
        if (handle_hls_media_playlist(&me) == 0) {
            print_enc_keys(&me);
        }
    }
    media_playlist_cleanup(&me);
    return 0;
}
