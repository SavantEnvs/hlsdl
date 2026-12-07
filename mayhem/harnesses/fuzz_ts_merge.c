/* VOD download with a separate audio rendition: download_hls(ctx, video, audio) reads both
 * one-segment playlists' segments from local files, then find_first_ts_packet() and
 * merge_packets() (src/mpegts.c: find_pmt/parse_pmt, merge_pmt, merge_ts_packets,
 * merge_with_raw_audio over ID3/ADTS/AC-3/E-AC-3) mux them.
 * Input: 2-byte big-endian video length, video segment bytes, audio segment bytes.
 * The playlists are fixed (a fuzzed playlist could name network URLs or device files).
 * A FILE-INPUT target (main() below, one process per input) (one process per input): upstream exit()s on some malformed
 * streams (mpegts.c merge_pmt "Components table to small"), which is harmless there. */
#include "fuzz_common.h"

static const char PL_VIDEO[] =
    "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:0\n"
    "#EXTINF:10.0,\nv.ts\n#EXT-X-ENDLIST\n";
static const char PL_AUDIO[] =
    "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:0\n"
    "#EXTINF:10.0,\na.ts\n#EXT-X-ENDLIST\n";

static int run_one(const uint8_t *data, size_t size)
{
    const uint8_t *v, *a;
    size_t vn, an;
    if (fz_split(data, size, &v, &vn, &a, &an)) return -1;
    fz_init_args();
    fz_write("v.ts", v, vn);
    fz_write("a.ts", a, an);

    hls_media_playlist_t me, me_audio;
    int ok = fz_load_media(&me, PL_VIDEO) == 0;
    memset(&me_audio, 0, sizeof(me_audio));
    me_audio.source = strdup(PL_AUDIO);
    me_audio.url = fz_path("a.m3u8");
    me_audio.orig_url = strdup(me_audio.url);
    ok = ok && handle_hls_media_playlist(&me_audio) == 0;
    if (ok) {
        write_ctx_t ctx = { .write = fz_discard };
        download_hls(&ctx, &me, &me_audio);
    }
    media_playlist_cleanup(&me);
    media_playlist_cleanup(&me_audio);
    fz_unlink("v.ts");
    fz_unlink("a.ts");
    return 0;
}

/* File-input entry point: hlsdl_fuzz <input file> (Mayhem passes @@). */
int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: %s <input file>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror(argv[1]); return 2; }
    size_t cap = 1 << 16, n = 0, r;
    uint8_t *buf = malloc(cap);
    while ((r = fread(buf + n, 1, cap - n, f)) > 0) {
        n += r;
        if (n == cap) buf = realloc(buf, cap *= 2);
    }
    fclose(f);
    fz_global_init();
    run_one(buf, n);
    rmdir(fz_dir);
    free(buf);
    return 0;
}
