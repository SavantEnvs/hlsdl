/* VOD download of one SAMPLE-AES segment: download_hls() -> decrypt_sample_aes() (src/hls.c:
 * find_pmt/parse_pmt, parse_ts_packet, PES reassembly, sample_aes_decrypt_nal_units over
 * H.264 NAL units with emulation prevention, sample_aes_decrypt_audio_data over ADTS/AC-3/
 * E-AC-3, AES-CBC). The input is the segment (a .ts file); the playlist and the 16-byte key
 * (hls_args.key_value, the -K option) are fixed, so the key cache always holds the same key.
 * A FILE-INPUT target (main() below, one process per input): upstream exit()s on some malformed streams (hls.c
 * sample_aes_handle_pes_data / decrypt_sample_aes size checks). */
#include "fuzz_common.h"

static const char PL[] =
    "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:0\n"
    "#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"k.bin\",IV=0x000102030405060708090a0b0c0d0e0f\n"
    "#EXTINF:10.0,\nseg.ts\n#EXT-X-ENDLIST\n";

static uint8_t KEY[16] = { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                           0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };

static int run_one(const uint8_t *data, size_t size)
{
    fz_init_args();
    hls_args.key_value = KEY;
    fz_write("seg.ts", data, size);
    hls_media_playlist_t me;
    if (fz_load_media(&me, PL) == 0) {
        write_ctx_t ctx = { .write = fz_discard };
        download_hls(&ctx, &me, NULL);
    }
    media_playlist_cleanup(&me);
    fz_unlink("seg.ts");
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
