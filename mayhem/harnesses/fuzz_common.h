/* Shared helpers for the hlsdl harnesses: everything is local (a URL without "://" is read
 * with fopen by hlsdl's own curl.c), so no network is touched. Scratch files live in a
 * per-process mkdtemp() directory under $TMPDIR. */
#ifndef HLSDL_FUZZ_COMMON_H
#define HLSDL_FUZZ_COMMON_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <curl/curl.h>
#include "hls.h"
#include "misc.h"

#ifndef FZ_LOGLEVEL
#define FZ_LOGLEVEL (-2) /* quiet; -DFZ_LOGLEVEL=2 when debugging a harness */
#endif

static char fz_dir[512];

static void fz_init_args(void)
{
    /* Same defaults main() sets, except: quiet logs and no retries (a retry sleeps 1s). */
    memset(&hls_args, 0, sizeof(hls_args));
    hls_args.loglevel = FZ_LOGLEVEL;
    hls_args.segment_download_retries = 0;
    hls_args.open_max_retries = 0;
    hls_args.live_start_offset_sec = HLSDL_LIVE_START_OFFSET_SEC;
    hls_args.live_duration_sec = HLSDL_LIVE_DURATION;
    hls_args.refresh_delay_sec = -1;
    hls_args.maxwidth = -1;
    hls_args.maxheight = -1;
}

static void fz_global_init(void)
{
    const char *t = getenv("TMPDIR");
    if (!t || !*t) t = "/tmp";
    snprintf(fz_dir, sizeof(fz_dir), "%s/hlsdl-fuzz-XXXXXX", t);
    if (!mkdtemp(fz_dir)) { perror("mkdtemp"); abort(); }
    curl_global_init(CURL_GLOBAL_ALL);
}

static char *fz_path(const char *name)
{
    size_t n = strlen(fz_dir) + strlen(name) + 2;
    char *p = malloc(n);
    snprintf(p, n, "%s/%s", fz_dir, name);
    return p;
}

static void fz_write(const char *name, const uint8_t *d, size_t n)
{
    char *p = fz_path(name);
    FILE *f = fopen(p, "wb");
    if (!f) { perror(p); abort(); }
    if (n && fwrite(d, 1, n, f) != n) { perror(p); abort(); }
    fclose(f);
    free(p);
}

static void fz_unlink(const char *name)
{
    char *p = fz_path(name);
    unlink(p);
    free(p);
}

static char *fz_strndup(const uint8_t *d, size_t n)
{
    char *s = malloc(n + 1);
    memcpy(s, d, n);
    s[n] = 0;
    return s;
}

static size_t fz_discard(const uint8_t *data, size_t len, void *opaque)
{
    (void)data; (void)opaque;
    return len;
}

/* Parse a media playlist text as hlsdl's main() does; returns 0 on success. */
static int fz_load_media(hls_media_playlist_t *me, const char *text)
{
    memset(me, 0, sizeof(*me));
    me->source = strdup(text);
    me->url = fz_path("p.m3u8");
    me->orig_url = strdup(me->url);
    if (get_playlist_type(me->source) != MEDIA_PLAYLIST) {
        return -1;
    }
    return handle_hls_media_playlist(me);
}

/* Split "a | b" by a 2-byte big-endian length prefix for the first part. */
static int fz_split(const uint8_t *d, size_t n, const uint8_t **a, size_t *an,
                    const uint8_t **b, size_t *bn)
{
    if (n < 2) return -1;
    size_t l = ((size_t)d[0] << 8) | d[1];
    d += 2; n -= 2;
    if (l > n) return -1;
    *a = d; *an = l; *b = d + l; *bn = n - l;
    return 0;
}
#endif
