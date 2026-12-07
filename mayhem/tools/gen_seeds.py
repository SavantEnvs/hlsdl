#!/usr/bin/env python3
"""Generate the small synthetic MPEG-TS / HLS seeds and test fixtures under mayhem/.

Deterministic (no randomness); re-run from the repo root to regenerate:
    python3 mayhem/tools/gen_seeds.py
AES-128 fixtures use the system `openssl enc` (CBC, PKCS#7, IV = media sequence number).
"""
import os
import struct
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def crc32_mpeg(data):
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) if crc & 0x80000000 else (crc << 1)
            crc &= 0xFFFFFFFF
    return crc


def ts_packet(pid, payload, pusi, cc, pcr=None):
    hdr = bytes([0x47, (0x40 if pusi else 0) | (pid >> 8), pid & 0xFF])
    af = b""
    if pcr is not None:
        base = pcr
        af = bytes([0x10]) + struct.pack(">IH", (base >> 1) & 0xFFFFFFFF, ((base & 1) << 15) | 0x7E00)
    room = 184
    if af or len(payload) < room:
        # adaptation field (with stuffing) to fill the packet
        need = room - len(payload) - 1
        if need < 0:
            payload = payload[: room - 1 - len(af)]
            need = room - len(payload) - 1
        body = af if af else (b"\x00" if need > 0 else b"")
        body = body + b"\xff" * (need - len(body))
        afc = 0x30
        pkt = hdr + bytes([afc | (cc & 0xF), len(body)]) + body + payload
    else:
        pkt = hdr + bytes([0x10 | (cc & 0xF)]) + payload
    assert len(pkt) == 188, len(pkt)
    return pkt


def psi(table_id, ext, body):
    sec = bytes([table_id]) + struct.pack(">H", 0xB000 | (len(body) + 9)) + struct.pack(">H", ext)
    sec += bytes([0xC1, 0x00, 0x00]) + body
    sec += struct.pack(">I", crc32_mpeg(sec))
    return b"\x00" + sec


def psi_packet(pid, section):
    # PSI as muxers write it: the section right after the header, 0xFF stuffing after it
    pkt = bytes([0x47, 0x40 | (pid >> 8), pid & 0xFF, 0x10]) + section
    return pkt + b"\xff" * (188 - len(pkt))


def pat(pmt_pid=0x1000):
    return psi_packet(0, psi(0x00, 1, struct.pack(">HH", 1, 0xE000 | pmt_pid)))


def pmt(streams, pcr_pid, pmt_pid=0x1000):
    body = struct.pack(">HH", 0xE000 | pcr_pid, 0xF000)
    for stype, pid in streams:
        body += bytes([stype]) + struct.pack(">HH", 0xE000 | pid, 0xF000)
    return psi_packet(pmt_pid, psi(0x02, 1, body))


def pts_bytes(pts, marker=0x21):
    return bytes([marker | ((pts >> 29) & 0x0E), (pts >> 22) & 0xFF, 0x01 | ((pts >> 14) & 0xFE),
                  (pts >> 7) & 0xFF, 0x01 | ((pts << 1) & 0xFE)])


def pes(stream_id, data, pts):
    hdr = bytes([0x80, 0x80, 5]) + pts_bytes(pts)
    ln = len(hdr) + len(data)
    return b"\x00\x00\x01" + bytes([stream_id]) + struct.pack(">H", ln if ln < 0x10000 and stream_id != 0xE0 else 0) + hdr + data


def packetize(pid, payload, cc0=0, pcr=None):
    out, cc, first = [], cc0, True
    while payload or first:
        chunk = payload[:184 if not (first and pcr is not None) else 176]
        payload = payload[len(chunk):]
        out.append(ts_packet(pid, chunk, first, cc, pcr if first else None))
        cc, first = cc + 1, False
    return b"".join(out)


def h264_au(i):
    sps = b"\x00\x00\x00\x01\x67\x42\xc0\x1e\xd9\x00\xa0\x47\xfe\xc8"
    pps = b"\x00\x00\x00\x01\x68\xce\x3c\x80"
    aud = b"\x00\x00\x00\x01\x09\xf0"
    # IDR slice: > 48 bytes so SAMPLE-AES encrypts a block, with an emulation-prevention byte
    slc = b"\x00\x00\x01\x65\x88\x84" + bytes(range(i, i + 40)) + b"\x00\x00\x03\x01" + bytes(range(64))
    return aud + sps + pps + slc


def adts_frame(i, n=40):
    flen = 7 + n
    hdr = bytes([0xFF, 0xF1, 0x50, 0x80 | ((flen >> 11) & 3), (flen >> 3) & 0xFF, ((flen & 7) << 5) | 0x1F, 0xFC])
    return hdr + bytes((i * 7 + k) & 0xFF for k in range(n))


def ac3_frame():
    # syncword, crc1, fscod=0 frmsizecod=8 (64 words = 128 bytes), bsid=8
    f = b"\x0b\x77\x00\x00\x08\x40" + b"\x00" * 122
    return f


def video_ts(frames=3, audio=True, vtype=0x1B, atype=0x0F):
    vpid, apid = 0x100, 0x101
    streams = [(vtype, vpid)] + ([(atype, apid)] if audio else [])
    out = pat() + pmt(streams, vpid)
    vcc = acc = 0
    for i in range(frames):
        p = packetize(vpid, pes(0xE0, h264_au(i), 90000 + 3000 * i), vcc, pcr=90000 + 3000 * i)
        vcc += len(p) // 188
        out += p
        if audio:
            a = packetize(apid, pes(0xC0, adts_frame(i) + adts_frame(i + 1), 90000 + 1920 * i), acc)
            acc += len(a) // 188
            out += a
    return out


def audio_ts(frames=3, stype=0x0F, sid=0xC0, frame=adts_frame):
    apid = 0x101
    out = pat() + pmt([(stype, apid)], apid)
    cc = 0
    for i in range(frames):
        fr = frame(i) if frame is adts_frame else frame()
        a = packetize(apid, pes(sid, fr, 90000 + 1920 * i), cc, pcr=90000 + 1920 * i)
        cc += len(a) // 188
        out += a
    return out


def id3_priv_ts(ts90k):
    # ID3v2.4 PRIV com.apple.streaming.transportStreamTimestamp, as raw-audio HLS streams carry
    owner = b"com.apple.streaming.transportStreamTimestamp\x00"
    data = owner + struct.pack(">Q", ts90k)
    frame = b"PRIV" + struct.pack(">I", len(data)) + b"\x00\x00" + data
    size = len(frame)
    syncsafe = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F, (size >> 7) & 0x7F, size & 0x7F])
    return b"ID3\x04\x00\x00" + syncsafe + frame


def write(rel, data):
    p = os.path.join(ROOT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(data)


def aes_cbc(data, key, iv):
    return subprocess.run(["openssl", "enc", "-aes-128-cbc", "-K", key.hex(), "-iv", iv.hex()],
                          input=data, stdout=subprocess.PIPE, check=True).stdout


def split(a, b):
    return struct.pack(">H", len(a)) + a + b


def main():
    # --- media / master playlists
    media = [
        b"#EXTM3U\n#EXT-X-VERSION:4\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:3\n#EXT-X-PLAYLIST-TYPE:VOD\n"
        b"#EXT-X-KEY:METHOD=AES-128,URI=\"k.bin\",IV=0x00112233445566778899aabbccddeeff\n"
        b"#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"720@0\"\n"
        b"#EXTINF:9.009,\n#EXT-X-BYTERANGE:1000@720\nseg.ts\n#EXTINF:9.009,title\n#EXT-X-BYTERANGE:500\nseg.ts\n"
        b"#EXT-X-DISCONTINUITY\n#EXT-X-KEY:METHOD=NONE\n#EXTINF:3.5,\n../b/seg2.ts?tok=1\n"
        b"#EXT-X-KEY:METHOD=SAMPLE-AES,URI=\"skd://k\",KEYFORMAT=\"identity\"\n#EXTINF:4,\n/abs/seg3.ts\n"
        b"#EXTINF:4,\nhttp://cdn.invalid/seg4.ts\n#EXT-X-ENDLIST\n",
        b"#EXTM3U\n#EXT-X-TARGETDURATION:6\n#EXT-X-MEDIA-SEQUENCE:100\n#EXTINF:6.0,\na.ts\n#EXTINF:6.0,\nb.ts\n",
    ]
    bases = [b"\x00", b"\x01"]
    for i, m in enumerate(media):
        write(f"mayhem/fuzz_media_playlist/testsuite/media{i}.m3u8", bases[i] + m)
    master = (b"#EXTM3U\n#EXT-X-VERSION:4\n"
              b"#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",NAME=\"English\",LANGUAGE=\"en\",DEFAULT=YES,URI=\"a/en.m3u8\"\n"
              b"#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",NAME=\"Deutsch\",LANGUAGE=\"de\",DEFAULT=NO,URI=\"a/de.m3u8\"\n"
              b"#EXT-X-STREAM-INF:BANDWIDTH=1280000,RESOLUTION=640x360,CODECS=\"avc1.42c01e,mp4a.40.2\",AUDIO=\"aud\"\n"
              b"low/index.m3u8\n"
              b"#EXT-X-STREAM-INF:PROGRAM-ID=1,BANDWIDTH=2560000,RESOLUTION=1280x720\nhttp://cdn.invalid/hi/index.m3u8\n")
    write("mayhem/fuzz_master_playlist/testsuite/master0.m3u8", b"\x00" + master)
    write("mayhem/fuzz_master_playlist/testsuite/master1.m3u8", b"\x01" + master)

    # --- TS merge: video+TS audio, video+raw ADTS audio (ID3 timestamp), video+AC-3 TS audio
    v = video_ts(3, audio=False)
    write("mayhem/fuzz_ts_merge/testsuite/ts_ts.bin", split(v, audio_ts(3)))
    write("mayhem/fuzz_ts_merge/testsuite/ts_adts.bin",
          split(v, id3_priv_ts(90000) + b"".join(adts_frame(i) for i in range(4))))
    write("mayhem/fuzz_ts_merge/testsuite/ts_ac3.bin", split(v, audio_ts(2, 0x81, 0xBD, ac3_frame)))

    # --- SAMPLE-AES segment: H.264 + ADTS audio TS
    # SAMPLE-AES stream types (Apple HLS Sample Encryption): 0xDB H.264, 0xCF ADTS, 0xC1 AC-3
    write("mayhem/fuzz_sample_aes/testsuite/av.ts", video_ts(3, True, 0xDB, 0xCF))
    write("mayhem/fuzz_sample_aes/testsuite/ac3.ts", audio_ts(2, 0xC1, 0xBD, ac3_frame))

    # --- AES-128 VOD: key | len(init) init | media (two byte ranges, each encrypted separately)
    key = bytes(range(16))
    init = pat() + pmt([(0x1B, 0x100)], 0x100)
    clear = video_ts(2, audio=True)
    h = len(clear) // 2
    # the harness playlist's EXT-X-KEY carries IV=0x0f0e0d0c0b0a09080706050403020100
    # (EXT-X-MAP under AES-128 requires an explicit IV)
    iv7 = iv8 = bytes(range(15, -1, -1))
    c1 = aes_cbc(clear[:h], key, iv7)
    c2 = aes_cbc(clear[h:], key, iv8)
    write("mayhem/fuzz_aes128_vod/testsuite/enc.bin", key + split(aes_cbc(init, key, iv7), c1 + c2))
    write("mayhem/fuzz_aes128_vod/testsuite/enc_noinit.bin", key + split(b"", c1 + c2))

    # --- test.sh fixtures (CLI known answers)
    write("mayhem/tests/clear.ts", clear)
    write("mayhem/tests/key.bin", key)
    write("mayhem/tests/enc1.ts", aes_cbc(clear[:h], key, (1).to_bytes(16, "big")))
    write("mayhem/tests/enc2.ts", aes_cbc(clear[h:], key, bytes.fromhex("00112233445566778899aabbccddeeff")))


if __name__ == "__main__":
    main()
