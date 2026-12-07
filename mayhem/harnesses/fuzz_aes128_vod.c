/* VOD download of an AES-128 stream with an EXT-X-MAP init section and byte ranges:
 * download_hls() -> vod_download_segment() -> get_data_from_localfile() range reads ->
 * fill_key_value() (reads the key file) -> decrypt_aes128() -> write_init_section()
 * (init_section_is_ts, same_init_section, find_first_ts_packet).
 * Input: 16-byte key, 2-byte big-endian init-section length, init section, media file.
 * The media file is split into two byte-ranged segments. The key file name carries a
 * per-input counter: fill_key_value() caches the key by URL in a static, so a fixed name
 * would make one input's result depend on the key of an earlier one. */
#include "fuzz_common.h"

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc; (void)argv;
    fz_global_init();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static unsigned long counter;
    const uint8_t *init, *seg;
    size_t initn, segn;
    char keyname[64], pl[1024];
    if (size < 16) return -1;
    if (fz_split(data + 16, size - 16, &init, &initn, &seg, &segn)) return -1;
    fz_init_args();
    snprintf(keyname, sizeof(keyname), "key%lu.bin", counter++);
    fz_write(keyname, data, 16);
    fz_write("init.mp4", init, initn);
    fz_write("seg.bin", seg, segn);
    size_t half = segn / 2;
    snprintf(pl, sizeof(pl),
             "#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:7\n"
             "#EXT-X-KEY:METHOD=AES-128,URI=\"%s\",IV=0x0f0e0d0c0b0a09080706050403020100\n"
             "#EXT-X-MAP:URI=\"init.mp4\"\n"
             "#EXTINF:5.0,\n#EXT-X-BYTERANGE:%zu@0\nseg.bin\n"
             "#EXTINF:5.0,\n#EXT-X-BYTERANGE:%zu\nseg.bin\n"
             "#EXT-X-ENDLIST\n",
             keyname, half, segn - half);
    hls_media_playlist_t me;
    if (fz_load_media(&me, pl) == 0) {
        write_ctx_t ctx = { .write = fz_discard };
        download_hls(&ctx, &me, NULL);
    }
    media_playlist_cleanup(&me);
    fz_unlink(keyname);
    fz_unlink("init.mp4");
    fz_unlink("seg.bin");
    return 0;
}
