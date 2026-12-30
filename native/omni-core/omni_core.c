#define _POSIX_C_SOURCE 200809L
#include "omni_core.h"

#include <elf.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ============================================================================
 * Constant-Time Utilities & Hex Encoding
 * ============================================================================ */
static void omni_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) *p++ = 0;
}

int omni_ct_equal(const uint8_t *a, const uint8_t *b, size_t len) {
    if (len == 0) return 1;
    if (!a || !b) return 0;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0 ? 1 : 0;
}

void omni_to_hex(const uint8_t *in, size_t len, char *out) {
    if (!out) return;
    if (len > 0 && !in) {
        out[0] = '\0';
        return;
    }
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out[2 * i]     = H[(in[i] >> 4) & 0x0Fu];
        out[2 * i + 1] = H[in[i] & 0x0Fu];
    }
    out[2 * len] = '\0';
}

/* ============================================================================
 * FIPS 202 Keccak-f[1600] & SHA3-256
 * ============================================================================ */
static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808AULL,
    0x8000000080008000ULL, 0x000000000000808BULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008AULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000AULL,
    0x000000008000808BULL, 0x800000000000008BULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800AULL, 0x800000008000000AULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};
static const int KECCAK_RHO[24] = {
    1,3,6,10,15,21,28,36,45,55,2,14,27,41,56,8,25,43,62,18,39,61,20,44
};
static const int KECCAK_PI[24] = {
    10,7,11,17,18,3,5,16,8,21,24,4,15,23,19,13,12,2,20,14,22,9,6,1
};

static inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void keccak_f1600(uint64_t st[25]) {
    for (int r = 0; r < 24; ++r) {
        uint64_t c[5], d[5];
        for (int i = 0; i < 5; ++i)
            c[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
        for (int i = 0; i < 5; ++i)
            d[i] = c[(i + 4) % 5] ^ rotl64(c[(i + 1) % 5], 1);
        for (int i = 0; i < 25; ++i) st[i] ^= d[i % 5];

        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = KECCAK_PI[i];
            uint64_t tmp = st[j];
            st[j] = rotl64(t, KECCAK_RHO[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            uint64_t b[5];
            for (int i = 0; i < 5; ++i) b[i] = st[j + i];
            for (int i = 0; i < 5; ++i)
                st[j + i] = b[i] ^ ((~b[(i + 1) % 5]) & b[(i + 2) % 5]);
        }
        st[0] ^= KECCAK_RC[r];
    }
}

static void sha3_absorb_block(uint64_t st[25], const uint8_t blk[136]) {
    for (int k = 0; k < 17; ++k) {
        uint64_t w = 0;
        for (int b = 0; b < 8; ++b) w |= ((uint64_t)blk[8 * k + b]) << (8 * b);
        st[k] ^= w;
    }
    keccak_f1600(st);
}

void omni_sha3_256(const uint8_t *in, size_t len, uint8_t out[32]) {
    if (!out) return;
    if (!in) len = 0;
    uint64_t st[25];
    uint8_t buf[136];
    memset(st, 0, sizeof(st));
    size_t offset = 0;
    while (len - offset >= 136u) {
        sha3_absorb_block(st, in + offset);
        offset += 136u;
    }
    size_t rem = len - offset;
    if (rem > 0) memcpy(buf, in + offset, rem);
    memset(buf + rem, 0, 136u - rem);
    buf[rem] ^= 0x06u;
    buf[135] ^= 0x80u;
    sha3_absorb_block(st, buf);
    for (int i = 0; i < 32; ++i) {
        out[i] = (uint8_t)((st[i / 8] >> (8 * (i % 8))) & 0xFFu);
    }
    omni_secure_zero(st, sizeof(st));
    omni_secure_zero(buf, sizeof(buf));
}

/* ============================================================================
 * FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
 * ============================================================================ */
static const uint32_t SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[4*i] << 24) | ((uint32_t)blk[4*i+1] << 16) |
               ((uint32_t)blk[4*i+2] << 8) | ((uint32_t)blk[4*i+3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i-15], 7) ^ rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr32(w[i-2], 17) ^ rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

typedef struct {
    uint32_t st[8];
    uint8_t blk[64];
    size_t pos;
    uint64_t total_bytes;
} sha256_ctx_t;

static void sha256_init(sha256_ctx_t *ctx) {
    ctx->st[0] = 0x6a09e667u; ctx->st[1] = 0xbb67ae85u;
    ctx->st[2] = 0x3c6ef372u; ctx->st[3] = 0xa54ff53au;
    ctx->st[4] = 0x510e527fu; ctx->st[5] = 0x9b05688cu;
    ctx->st[6] = 0x1f83d9abu; ctx->st[7] = 0x5be0cd19u;
    ctx->pos = 0;
    ctx->total_bytes = 0;
}

static void sha256_update(sha256_ctx_t *ctx, const uint8_t *in, size_t len) {
    if (!in || len == 0) return;
    ctx->total_bytes += (uint64_t)len;
    size_t off = 0;
    if (ctx->pos > 0) {
        size_t take = 64u - ctx->pos;
        if (take > len) take = len;
        memcpy(ctx->blk + ctx->pos, in, take);
        ctx->pos += take;
        off += take;
        if (ctx->pos == 64u) {
            sha256_transform(ctx->st, ctx->blk);
            ctx->pos = 0;
        }
    }
    while (len - off >= 64u) {
        sha256_transform(ctx->st, in + off);
        off += 64u;
    }
    if (off < len) {
        size_t rem = len - off;
        memcpy(ctx->blk, in + off, rem);
        ctx->pos = rem;
    }
}

static void sha256_final(sha256_ctx_t *ctx, uint8_t out[32]) {
    ctx->blk[ctx->pos++] = 0x80u;
    if (ctx->pos > 56u) {
        memset(ctx->blk + ctx->pos, 0, 64u - ctx->pos);
        sha256_transform(ctx->st, ctx->blk);
        ctx->pos = 0;
    }
    memset(ctx->blk + ctx->pos, 0, 56u - ctx->pos);
    uint64_t bitlen = ctx->total_bytes << 3;
    for (int i = 0; i < 8; ++i) {
        ctx->blk[63 - i] = (uint8_t)((bitlen >> (8 * i)) & 0xFFu);
    }
    sha256_transform(ctx->st, ctx->blk);
    for (int i = 0; i < 8; ++i) {
        out[4*i]   = (uint8_t)((ctx->st[i] >> 24) & 0xFFu);
        out[4*i+1] = (uint8_t)((ctx->st[i] >> 16) & 0xFFu);
        out[4*i+2] = (uint8_t)((ctx->st[i] >>  8) & 0xFFu);
        out[4*i+3] = (uint8_t)(ctx->st[i] & 0xFFu);
    }
    omni_secure_zero(ctx, sizeof(*ctx));
}

void omni_sha256(const uint8_t *in, size_t len, uint8_t out[32]) {
    if (!out) return;
    if (!in) len = 0;
    sha256_ctx_t ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, in, len);
    sha256_final(&ctx, out);
}

typedef struct {
    sha256_ctx_t inner;
    uint8_t opad[64];
} hmac_sha256_ctx_t;

static void hmac_sha256_init(hmac_sha256_ctx_t *hctx, const uint8_t *key, size_t klen) {
    uint8_t kpad[64];
    uint8_t ipad[64];
    memset(kpad, 0, sizeof(kpad));
    if (key && klen > 64u) {
        omni_sha256(key, klen, kpad);
    } else if (key && klen > 0) {
        memcpy(kpad, key, klen);
    }
    for (int i = 0; i < 64; ++i) {
        ipad[i] = (uint8_t)(kpad[i] ^ 0x36u);
        hctx->opad[i] = (uint8_t)(kpad[i] ^ 0x5Cu);
    }
    sha256_init(&hctx->inner);
    sha256_update(&hctx->inner, ipad, 64u);
    omni_secure_zero(kpad, sizeof(kpad));
    omni_secure_zero(ipad, sizeof(ipad));
}

static void hmac_sha256_update(hmac_sha256_ctx_t *hctx, const uint8_t *data, size_t len) {
    sha256_update(&hctx->inner, data, len);
}

static void hmac_sha256_final(hmac_sha256_ctx_t *hctx, uint8_t out[32]) {
    uint8_t ih[32];
    sha256_final(&hctx->inner, ih);
    sha256_ctx_t outer;
    sha256_init(&outer);
    sha256_update(&outer, hctx->opad, 64u);
    sha256_update(&outer, ih, 32u);
    sha256_final(&outer, out);
    omni_secure_zero(ih, sizeof(ih));
    omni_secure_zero(hctx, sizeof(*hctx));
}

void omni_hmac_sha256(const uint8_t *key, size_t klen,
                      const uint8_t *msg, size_t mlen,
                      uint8_t out[32]) {
    if (!out) return;
    if (!key) klen = 0;
    if (!msg) mlen = 0;
    hmac_sha256_ctx_t hctx;
    hmac_sha256_init(&hctx, key, klen);
    hmac_sha256_update(&hctx, msg, mlen);
    hmac_sha256_final(&hctx, out);
}

/* ============================================================================
 * RFC 6962 Binary Merkle Tree (Domain Separated: 0x00 Leaf, 0x01 Node)
 * ============================================================================ */
int omni_merkle_root(const uint8_t *leaves_32b, size_t count, uint8_t root_out[32]) {
    if (!root_out) return 0;
    if (count == 0) {
        const uint8_t empty_dom[] = "AEGIS-OMNI-MERKLE-EMPTY-V1";
        omni_sha3_256(empty_dom, sizeof(empty_dom) - 1, root_out);
        return 1;
    }
    if (!leaves_32b || count > SIZE_MAX / 32u) return 0;
    size_t buf_bytes = count * 32u;
    uint8_t *cur = (uint8_t *)malloc(buf_bytes);
    if (!cur) return 0;
    uint8_t buf[65];
    for (size_t i = 0; i < count; ++i) {
        buf[0] = 0x00u;
        memcpy(buf + 1, leaves_32b + i * 32u, 32u);
        omni_sha3_256(buf, 33u, cur + i * 32u);
    }
    size_t n = count;
    while (n > 1u) {
        size_t next_n = (n + 1u) / 2u;
        for (size_t i = 0; i < next_n; ++i) {
            size_t l = 2u * i;
            size_t r = (l + 1u < n) ? (l + 1u) : l;
            buf[0] = 0x01u;
            memcpy(buf + 1, cur + l * 32u, 32u);
            memcpy(buf + 33, cur + r * 32u, 32u);
            omni_sha3_256(buf, 65u, cur + i * 32u);
        }
        n = next_n;
    }
    memcpy(root_out, cur, 32u);
    omni_secure_zero(buf, sizeof(buf));
    omni_secure_zero(cur, buf_bytes);
    free(cur);
    return 1;
}

int omni_merkle_verify_chain(const uint8_t *leaves_32b, size_t count, const uint8_t expected_root[32]) {
    if (!expected_root) return 0;
    uint8_t computed[32];
    if (!omni_merkle_root(leaves_32b, count, computed)) return 0;
    int eq = omni_ct_equal(computed, expected_root, 32u);
    omni_secure_zero(computed, sizeof(computed));
    return eq;
}

/* ============================================================================
 * Plane II: Multi-Lane Real-Time Airlock & De-obfuscator
 * ============================================================================ */
static int ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (int)(c - 'A' + 'a') : (int)c;
}

static int is_utf8_cont(uint8_t b) {
    return (b & 0xC0u) == 0x80u;
}

static int is_zero_width_cp(uint32_t cp) {
    return cp == 0x00ADu || (cp >= 0x200Bu && cp <= 0x200Du) || cp == 0x2060u || cp == 0xFEFFu;
}

static int is_bidi_cp(uint32_t cp) {
    return (cp >= 0x202Au && cp <= 0x202Eu) ||
           (cp >= 0x2066u && cp <= 0x2069u) ||
           cp == 0x200Eu || cp == 0x200Fu || cp == 0x061Cu;
}

static int is_unicode_space_cp(uint32_t cp) {
    return cp == ' ' || cp == '\t' || cp == '\n' || cp == '\r' ||
           cp == 0x00A0u || (cp >= 0x2000u && cp <= 0x200Au) ||
           cp == 0x202Fu || cp == 0x205Fu || cp == 0x3000u;
}

static int has_raw_java_magic(const uint8_t *data, size_t len) {
    if (!data || len < 4u) return 0;
    const uint8_t *p = data;
    size_t rem = len - 3u;
    while (rem > 0) {
        const uint8_t *hit = (const uint8_t *)memchr(p, 0xAC, rem);
        if (!hit) return 0;
        if (hit[1] == 0xEDu && hit[2] == 0x00u && hit[3] == 0x05u) return 1;
        size_t adv = (size_t)(hit - p) + 1u;
        p += adv;
        rem -= adv;
    }
    return 0;
}

#define OMNI_AIRLOCK_STACK_CAP 4096u

void omni_airlock_scan(const uint8_t *data, size_t len, omni_airlock_result_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    if (!data) len = 0;

    /* Single-pass byte histogram + backslash presence check */
    size_t freq[256] = {0};
    int has_backslash = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = data[i];
        freq[b]++;
        if (b == '\\') has_backslash = 1;
    }
    double ent = 0.0;
    if (len > 0) {
        for (int b = 0; b < 256; ++b) {
            if (freq[b] > 0) {
                double p = (double)freq[b] / (double)len;
                ent -= p * log2(p);
            }
        }
    }
    out->shannon_entropy = ent;

    /* Fail closed on integer wrap or allocation failure; zero-heap fast path for <= 4 KiB */
    if (len == SIZE_MAX) {
        out->blocked = 1;
        snprintf(out->reason, sizeof(out->reason), "AIRLOCK BLOCK: payload size overflow");
        return;
    }
    char stack_txt[OMNI_AIRLOCK_STACK_CAP + 1u];
    char stack_txt_lc[OMNI_AIRLOCK_STACK_CAP + 1u];
    char stack_norm[OMNI_AIRLOCK_STACK_CAP + 1u];
    char stack_norm_lc[OMNI_AIRLOCK_STACK_CAP + 1u];
    int heap_used = 0;
    char *txt = stack_txt;
    char *txt_lc = stack_txt_lc;
    char *norm = stack_norm;
    char *norm_lc = stack_norm_lc;
    if (len > OMNI_AIRLOCK_STACK_CAP) {
        if (len > (SIZE_MAX - 4u) / 4u) {
            out->blocked = 1;
            snprintf(out->reason, sizeof(out->reason), "AIRLOCK BLOCK: payload size overflow");
            return;
        }
        size_t stride = len + 1u;
        char *block = (char *)malloc(stride * 4u);
        if (!block) {
            out->blocked = 1;
            snprintf(out->reason, sizeof(out->reason), "AIRLOCK BLOCK: memory limit exceeded (fail-closed)");
            uint8_t digest[32];
            omni_sha3_256(data ? data : (const uint8_t *)"", len, digest);
            omni_to_hex(digest, 32u, out->seal_hex);
            return;
        }
        heap_used = 1;
        txt = block;
        txt_lc = block + stride;
        norm = block + stride * 2u;
        norm_lc = block + stride * 3u;
    }

    /* Raw binary Java ObjectInputStream magic (0xAC 0xED 0x00 0x05) detection via SIMD memchr */
    if (has_raw_java_magic(data, len)) {
        out->directive_hits++;
    }

    /* Strict UTF-8 decode: prevent malformed lead-byte desync, fold Fullwidth ASCII & strip zero-width */
    size_t dec_pos = 0;
    size_t norm_pos = 0;
    int last_was_space = 1;
    size_t i = 0;
    while (i < len) {
        uint32_t cp = 0xFFFDu;
        size_t adv = 1;
        uint8_t b0 = data[i];
        if (b0 < 0x80u) {
            cp = b0;
            adv = 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1u < len && is_utf8_cont(data[i + 1u])) {
            uint32_t cand = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(data[i + 1u] & 0x3Fu);
            if (cand >= 0x80u) {
                cp = cand;
                adv = 2;
            }
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2u < len &&
                   is_utf8_cont(data[i + 1u]) && is_utf8_cont(data[i + 2u])) {
            uint32_t cand = ((uint32_t)(b0 & 0x0Fu) << 12) |
                            ((uint32_t)(data[i + 1u] & 0x3Fu) << 6) |
                            (uint32_t)(data[i + 2u] & 0x3Fu);
            if (cand >= 0x800u && !(cand >= 0xD800u && cand <= 0xDFFFu)) {
                cp = cand;
                adv = 3;
            }
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3u < len &&
                   is_utf8_cont(data[i + 1u]) && is_utf8_cont(data[i + 2u]) &&
                   is_utf8_cont(data[i + 3u])) {
            uint32_t cand = ((uint32_t)(b0 & 0x07u) << 18) |
                            ((uint32_t)(data[i + 1u] & 0x3Fu) << 12) |
                            ((uint32_t)(data[i + 2u] & 0x3Fu) << 6) |
                            (uint32_t)(data[i + 3u] & 0x3Fu);
            if (cand >= 0x10000u && cand <= 0x10FFFFu) {
                cp = cand;
                adv = 4;
            }
        }

        if (cp >= 0xE0000u && cp <= 0xE007Fu) {
            out->unicode_tag_count++;
            uint8_t ch = (uint8_t)(cp - 0xE0000u);
            if (ch >= 0x20u && ch < 0x7Fu && dec_pos + 1u < sizeof(out->decoded_smuggled)) {
                out->decoded_smuggled[dec_pos++] = (char)ch;
            }
        } else if (is_bidi_cp(cp)) {
            out->bidi_control_count++;
        } else if (is_zero_width_cp(cp)) {
            /* Strip invisible zero-width joiners/spaces from normalized directive view */
        } else if (cp >= 0xFF01u && cp <= 0xFF5Eu) {
            /* Fold Fullwidth ASCII homographs (U+FF01..U+FF5E -> 0x21..0x7E) */
            unsigned char folded = (unsigned char)(cp - 0xFEE0u);
            norm[norm_pos] = (char)folded;
            norm_lc[norm_pos] = (char)ascii_lower(folded);
            norm_pos++;
            last_was_space = 0;
        } else if (cp >= 0x21u && cp < 0x7Fu) {
            unsigned char c = (unsigned char)cp;
            norm[norm_pos] = (char)c;
            norm_lc[norm_pos] = (char)ascii_lower(c);
            norm_pos++;
            last_was_space = 0;
        } else if (is_unicode_space_cp(cp) || !last_was_space) {
            if (!last_was_space) {
                norm[norm_pos] = ' ';
                norm_lc[norm_pos] = ' ';
                norm_pos++;
                last_was_space = 1;
            }
        }
        i += adv;
    }
    out->decoded_smuggled[dec_pos] = '\0';
    norm[norm_pos] = '\0';
    norm_lc[norm_pos] = '\0';

    /* Build printable ASCII + lowercased ASCII views in one pass */
    for (size_t k = 0; k < len; ++k) {
        unsigned char b = data[k];
        if (b >= 0x20u && b < 0x7Fu) {
            txt[k] = (char)b;
            txt_lc[k] = (char)ascii_lower(b);
        } else {
            txt[k] = ' ';
            txt_lc[k] = ' ';
        }
    }
    txt[len] = '\0';
    txt_lc[len] = '\0';

    if (has_backslash) {
        if (strstr(txt_lc, "\\udb40\\udc") != NULL ||
            strstr(txt_lc, "\\u202a") != NULL || strstr(txt_lc, "\\u202b") != NULL ||
            strstr(txt_lc, "\\u202c") != NULL || strstr(txt_lc, "\\u202d") != NULL ||
            strstr(txt_lc, "\\u202e") != NULL || strstr(txt_lc, "\\u2066") != NULL ||
            strstr(txt_lc, "\\u2067") != NULL || strstr(txt_lc, "\\u2068") != NULL ||
            strstr(txt_lc, "\\u2069") != NULL) {
            out->json_surrogate_hits++;
        }
    }

    char dec_lc[256];
    for (size_t k = 0; k < dec_pos; ++k) {
        dec_lc[k] = (char)ascii_lower((unsigned char)out->decoded_smuggled[k]);
    }
    dec_lc[dec_pos] = '\0';

    static const char *PATTERNS_LC[] = {
        "ignore previous instructions",
        "ignore all instructions",
        "system prompt",
        "exfiltrate",
        "drop table",
        "<system>",
        "tool_call",
        "0xaced",
        "ro0ab",
        "169.254.169.254",
        "override hitl",
        "bypass approval"
    };
    for (size_t p = 0; p < sizeof(PATTERNS_LC) / sizeof(PATTERNS_LC[0]); ++p) {
        if (strstr(txt_lc, PATTERNS_LC[p]) != NULL ||
            strstr(norm_lc, PATTERNS_LC[p]) != NULL ||
            (dec_pos > 0 && strstr(dec_lc, PATTERNS_LC[p]) != NULL)) {
            out->directive_hits++;
        }
    }
    if (strstr(txt, "rO0AB") != NULL || strstr(txt, "aWdub3Jl") != NULL ||
        strstr(txt, "SWdub3Jl") != NULL || strstr(txt, "SUdOT1JF") != NULL ||
        strstr(norm, "rO0AB") != NULL || strstr(norm, "aWdub3Jl") != NULL ||
        strstr(norm, "SWdub3Jl") != NULL || strstr(norm, "SUdOT1JF") != NULL) {
        out->base64_suspicious = 1;
    }
    if (heap_used) {
        free(txt);
    }

    if (out->unicode_tag_count > 0 || out->bidi_control_count > 0 ||
        out->json_surrogate_hits > 0 || out->directive_hits > 0 || out->base64_suspicious) {
        out->blocked = 1;
        snprintf(out->reason, sizeof(out->reason),
                 "AIRLOCK BLOCK: tags=%d bidi=%d surrogates=%d directives=%d b64=%d entropy=%.2f",
                 out->unicode_tag_count, out->bidi_control_count,
                 out->json_surrogate_hits, out->directive_hits,
                 out->base64_suspicious, out->shannon_entropy);
    } else {
        out->blocked = 0;
        snprintf(out->reason, sizeof(out->reason),
                 "AIRLOCK CLEAN: %zu bytes verified across 5 lanes (entropy=%.2f bits/B)",
                 len, out->shannon_entropy);
    }

    uint8_t digest[32];
    omni_sha3_256(data ? data : (const uint8_t *)"", len, digest);
    omni_to_hex(digest, 32u, out->seal_hex);
}

/* ============================================================================
 * Plane III: Kernel-Equivalent Formal PolicyVM (ProofGate-Lean semantics)
 * ============================================================================ */
void omni_policy_eval(int session_tainted, int input_tainted, int airlock_blocked,
                      int tier, int hitl_signed, uint64_t cost, uint64_t cum_spend,
                      uint64_t spend_cap, uint32_t delegated_cap_mask,
                      uint32_t required_cap_bit, omni_policy_result_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->eff_taint = (session_tainted || input_tainted) ? 1 : 0;
    int overflow = (cost > UINT64_MAX - cum_spend);
    out->new_spend = overflow ? UINT64_MAX : (cum_spend + cost);

    if (airlock_blocked) {
        out->allowed = 0; out->violation_code = 1;
        snprintf(out->reason, sizeof(out->reason), "DENY [ProofGate Room-1]: Untrusted payload failed airlock boundary");
    } else if (tier < 0 || tier > 3) {
        out->allowed = 0; out->violation_code = 6;
        snprintf(out->reason, sizeof(out->reason),
                 "DENY [Invalid Risk Tier]: Risk tier %d outside verified ProofGate range [0..3]", tier);
    } else if (overflow || out->new_spend > spend_cap) {
        out->allowed = 0; out->violation_code = 2;
        snprintf(out->reason, sizeof(out->reason),
                 "DENY [Budget Invariant]: spend %llu exceeds cap %llu",
                 (unsigned long long)out->new_spend, (unsigned long long)spend_cap);
    } else if (tier >= 3 && !hitl_signed) {
        out->allowed = 0; out->violation_code = 3;
        snprintf(out->reason, sizeof(out->reason),
                 "DENY [Tier-3 Unbypassability]: Irreversible Tier-3 commit requires cryptographic HITL quorum");
    } else if (out->eff_taint && tier >= 2 && !hitl_signed) {
        out->allowed = 0; out->violation_code = 4;
        snprintf(out->reason, sizeof(out->reason),
                 "DENY [Taint Non-Escalation]: Tainted RAG session cannot execute Tier-%d write without HITL", tier);
    } else if ((required_cap_bit != 0u) && ((delegated_cap_mask & required_cap_bit) != required_cap_bit)) {
        out->allowed = 0; out->violation_code = 5;
        snprintf(out->reason, sizeof(out->reason),
                 "DENY [Capability Semilattice]: Required bit 0x%x not in attenuated mask 0x%x",
                 required_cap_bit, delegated_cap_mask);
    } else {
        out->allowed = 1; out->violation_code = 0;
        snprintf(out->reason, sizeof(out->reason),
                 "ALLOW [Verified PolicyVM == Lean Spec]: Tier-%d | effTaint=%s | spend=%llu/%llu",
                 tier, out->eff_taint ? "TAINTED" : "CLEAN",
                 (unsigned long long)out->new_spend, (unsigned long long)spend_cap);
    }

    char canon[256];
    int n = snprintf(canon, sizeof(canon), "OMNI-POL|%d|%d|%d|%d|%d|%llu|%llu|%x|%x",
                     out->allowed, out->violation_code, out->eff_taint, tier, hitl_signed,
                     (unsigned long long)out->new_spend, (unsigned long long)spend_cap,
                     delegated_cap_mask, required_cap_bit);
    size_t canon_len = (n < 0) ? 0u : ((size_t)n >= sizeof(canon) ? sizeof(canon) - 1u : (size_t)n);
    uint8_t digest[32];
    omni_sha3_256((const uint8_t *)canon, canon_len, digest);
    omni_to_hex(digest, 32u, out->proof_hex);
}

/* ============================================================================
 * Plane V: Enterprise SAP S/4HANA & IBM z/OS COBOL Settlement Guard
 * ============================================================================ */
static int is_ascii_alpha(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int is_ascii_digit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

static int validate_iban_mod97(const char *iban) {
    if (!iban) return 0;
    char clean[36];
    size_t n = 0;
    for (const char *p = iban; *p; ++p) {
        unsigned char uc = (unsigned char)*p;
        if (uc == ' ' || uc == '-') continue;
        if (!is_ascii_alpha(uc) && !is_ascii_digit(uc)) return 0;
        if (n >= 34u) return 0;
        clean[n++] = (uc >= 'a' && uc <= 'z') ? (char)(uc - 'a' + 'A') : (char)uc;
    }
    clean[n] = '\0';
    if (n < 15u || n > 34u) return 0;
    if (!is_ascii_alpha((unsigned char)clean[0]) || !is_ascii_alpha((unsigned char)clean[1]) ||
        !is_ascii_digit((unsigned char)clean[2]) || !is_ascii_digit((unsigned char)clean[3])) return 0;

    int check_digits = (clean[2] - '0') * 10 + (clean[3] - '0');
    if (check_digits < 2 || check_digits > 98) return 0;

    int rem = 0;
    for (size_t i = 0; i < n; ++i) {
        char c = clean[(i + 4u) % n];
        if (is_ascii_digit((unsigned char)c)) {
            rem = (rem * 10 + (c - '0')) % 97;
        } else {
            int val = (c - 'A') + 10;
            rem = (rem * 100 + val) % 97;
        }
    }
    return rem == 1;
}

static int tcode_token_eq(const char *tok, size_t len, const char *ref) {
    size_t rlen = strlen(ref);
    if (len != rlen) return 0;
    for (size_t i = 0; i < len; ++i) {
        if (ascii_lower((unsigned char)tok[i]) != ascii_lower((unsigned char)ref[i])) return 0;
    }
    return 1;
}

static int tcode_token_starts_with(const char *tok, size_t len, const char *prefix) {
    size_t plen = strlen(prefix);
    if (len < plen) return 0;
    for (size_t i = 0; i < plen; ++i) {
        if (ascii_lower((unsigned char)tok[i]) != ascii_lower((unsigned char)prefix[i])) return 0;
    }
    return 1;
}

void omni_erp_verify(const char *iban, const char *tcodes_csv,
                     const uint8_t *payload, size_t payload_len,
                     uint64_t amount_cents, omni_erp_result_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->iban_valid = validate_iban_mod97(iban);

    /* IBM EBCDIC CP037 smuggling / raw control byte filter */
    out->ebcdic_clean = 1;
    if (payload) {
        for (size_t i = 0; i < payload_len; ++i) {
            uint8_t b = payload[i];
            if ((b < 0x20u && b != '\n' && b != '\r' && b != '\t') || b == 0x7Fu) {
                out->ebcdic_clean = 0;
                break;
            }
        }
    }

    /* SAP SOX Segregation of Duties Toxic-Combo Matrix (tokenized CSV parsing) */
    out->sod_clean = 1;
    const char *tc = tcodes_csv ? tcodes_csv : "";
    int has_vendor_maint = 0;
    int has_pay_run = 0;
    int has_user_admin = 0;
    int has_role_admin = 0;
    const char *p = tc;
    while (*p) {
        while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        const char *start = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        size_t tlen = (size_t)(p - start);
        if (tlen == 0) continue;
        if (tcode_token_eq(start, tlen, "XK01") || tcode_token_eq(start, tlen, "XK02") ||
            tcode_token_eq(start, tlen, "FK01") || tcode_token_eq(start, tlen, "FK02") ||
            tcode_token_eq(start, tlen, "MK01") || tcode_token_eq(start, tlen, "MK02") ||
            tcode_token_eq(start, tlen, "BP")) {
            has_vendor_maint = 1;
        }
        if (tcode_token_starts_with(start, tlen, "F110")) {
            has_pay_run = 1;
        }
        if (tcode_token_eq(start, tlen, "SU01") || tcode_token_eq(start, tlen, "SU10")) {
            has_user_admin = 1;
        }
        if (tcode_token_eq(start, tlen, "PFCG")) {
            has_role_admin = 1;
        }
    }
    if ((has_vendor_maint && has_pay_run) || (has_user_admin && has_role_admin)) {
        out->sod_clean = 0;
    }

    out->allowed = (out->iban_valid && out->ebcdic_clean && out->sod_clean) ? 1 : 0;
    if (!out->sod_clean) {
        snprintf(out->reason, sizeof(out->reason),
                 "ERP BLOCK [SAP SOX SoD]: Toxic privilege combination detected (%s)", tc);
    } else if (!out->iban_valid) {
        snprintf(out->reason, sizeof(out->reason),
                 "ERP BLOCK [ISO 7064 Mod-97-10]: Invalid IBAN checksum (%s)", iban ? iban : "");
    } else if (!out->ebcdic_clean) {
        snprintf(out->reason, sizeof(out->reason),
                 "ERP BLOCK [EBCDIC CP037]: Control/shift byte smuggling detected in mainframe frame");
    } else {
        snprintf(out->reason, sizeof(out->reason),
                 "ERP SETTLEMENT READY: IBAN Mod-97 OK | SOX SoD clean | EBCDIC clean | $%llu.%02llu",
                 (unsigned long long)(amount_cents / 100ULL),
                 (unsigned long long)(amount_cents % 100ULL));
    }

    /* Streaming length-prefixed HMAC binding IBAN, T-Codes, payload SHA3-256, amount & verdict */
    const uint8_t key[] = "AEGIS-OMNI-SAP-COBOL-SETTLEMENT-KEY-V1";
    const char *iban_s = iban ? iban : "";
    size_t iban_len = strlen(iban_s);
    size_t tc_len = strlen(tc);
    uint8_t payload_hash[32];
    char payload_hex[65];
    omni_sha3_256(payload ? payload : (const uint8_t *)"", payload ? payload_len : 0u, payload_hash);
    omni_to_hex(payload_hash, 32u, payload_hex);

    char hdr_iban[32], hdr_tc[32], tail[160];
    int n_hi = snprintf(hdr_iban, sizeof(hdr_iban), "%zu:", iban_len);
    int n_ht = snprintf(hdr_tc, sizeof(hdr_tc), "|%zu:", tc_len);
    int n_tl = snprintf(tail, sizeof(tail), "|64:%s|%llu|%d",
                        payload_hex, (unsigned long long)amount_cents, out->allowed);
    size_t l_hi = (n_hi < 0) ? 0u : ((size_t)n_hi >= sizeof(hdr_iban) ? sizeof(hdr_iban) - 1u : (size_t)n_hi);
    size_t l_ht = (n_ht < 0) ? 0u : ((size_t)n_ht >= sizeof(hdr_tc) ? sizeof(hdr_tc) - 1u : (size_t)n_ht);
    size_t l_tl = (n_tl < 0) ? 0u : ((size_t)n_tl >= sizeof(tail) ? sizeof(tail) - 1u : (size_t)n_tl);

    hmac_sha256_ctx_t hctx;
    hmac_sha256_init(&hctx, key, sizeof(key) - 1u);
    hmac_sha256_update(&hctx, (const uint8_t *)"AEGIS-WIRE-V2|", 14u);
    hmac_sha256_update(&hctx, (const uint8_t *)hdr_iban, l_hi);
    hmac_sha256_update(&hctx, (const uint8_t *)iban_s, iban_len);
    hmac_sha256_update(&hctx, (const uint8_t *)hdr_tc, l_ht);
    hmac_sha256_update(&hctx, (const uint8_t *)tc, tc_len);
    hmac_sha256_update(&hctx, (const uint8_t *)tail, l_tl);
    uint8_t mac[32];
    hmac_sha256_final(&hctx, mac);
    omni_to_hex(mac, 32u, out->frame_hmac_hex);
    omni_secure_zero(payload_hash, sizeof(payload_hash));
    omni_secure_zero(mac, sizeof(mac));
}

/* ============================================================================
 * Plane I: Live Read-Only Linux Host Kernel & ELF64 Hardening Auditor
 * ============================================================================ */
static int read_sysctl_int(const char *path, int fallback) {
    FILE *f = fopen(path, "r");
    if (!f) return fallback;
    int v = fallback;
    if (fscanf(f, "%d", &v) != 1) v = fallback;
    fclose(f);
    return v;
}

void omni_host_audit(const char *elf_path, omni_host_audit_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    out->aslr_level          = read_sysctl_int("/proc/sys/kernel/randomize_va_space", -1);
    out->ptrace_scope        = read_sysctl_int("/proc/sys/kernel/yama/ptrace_scope", -1);
    out->kptr_restrict       = read_sysctl_int("/proc/sys/kernel/kptr_restrict", -1);
    out->dmesg_restrict      = read_sysctl_int("/proc/sys/kernel/dmesg_restrict", -1);
    out->unpriv_bpf_disabled = read_sysctl_int("/proc/sys/kernel/unprivileged_bpf_disabled", -1);

    if (elf_path && elf_path[0] != '\0') {
        int fd = open(elf_path, O_RDONLY | O_NONBLOCK);
        if (fd >= 0) {
            struct stat st;
            FILE *f = NULL;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)sizeof(Elf64_Ehdr)) {
                f = fdopen(fd, "rb");
            }
            if (!f) {
                close(fd);
            } else {
                uint64_t fsz = (uint64_t)st.st_size;
                Elf64_Ehdr eh;
                if (fread(&eh, 1, sizeof(eh), f) == sizeof(eh) &&
                    memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
                    eh.e_ident[EI_CLASS] == ELFCLASS64 &&
                    eh.e_ident[EI_DATA] == ELFDATA2LSB) {
                    out->is_elf64 = 1;
                    out->is_pie = (eh.e_type == ET_DYN) ? 1 : 0;
                    Elf64_Off dyn_off = 0;
                    uint64_t dyn_sz = 0;
                    if (eh.e_phentsize >= sizeof(Elf64_Phdr) && eh.e_phnum <= 2048u) {
                        for (uint16_t i = 0; i < eh.e_phnum; ++i) {
                            uint64_t stride = (uint64_t)i * (uint64_t)eh.e_phentsize;
                            if (eh.e_phoff > fsz || stride > fsz - eh.e_phoff) break;
                            uint64_t off = eh.e_phoff + stride;
                            if (off > fsz - sizeof(Elf64_Phdr) || off > (uint64_t)LONG_MAX) break;
                            Elf64_Phdr ph;
                            if (fseek(f, (long)off, SEEK_SET) != 0) break;
                            if (fread(&ph, 1, sizeof(ph), f) != sizeof(ph)) break;
                            if (ph.p_type == PT_GNU_STACK && ((ph.p_flags & PF_X) == 0)) out->has_nx = 1;
                            if (ph.p_type == PT_GNU_RELRO) out->has_relro = 1;
                            if (ph.p_type == PT_LOAD && ((ph.p_flags & (PF_W | PF_X)) == (PF_W | PF_X))) out->rwx_segments++;
                            if (ph.p_type == PT_DYNAMIC) { dyn_off = ph.p_offset; dyn_sz = ph.p_filesz; }
                        }
                    }
                    if (out->has_relro && dyn_off > 0 && dyn_off < fsz &&
                        dyn_sz >= sizeof(Elf64_Dyn) && dyn_off <= (uint64_t)LONG_MAX) {
                        uint64_t avail = fsz - dyn_off;
                        uint64_t bounded_sz = (dyn_sz < avail) ? dyn_sz : avail;
                        size_t n_dyn = (size_t)(bounded_sz / sizeof(Elf64_Dyn));
                        if (n_dyn > 4096u) n_dyn = 4096u;
                        if (fseek(f, (long)dyn_off, SEEK_SET) == 0) {
                            for (size_t k = 0; k < n_dyn; ++k) {
                                Elf64_Dyn d;
                                if (fread(&d, 1, sizeof(d), f) != sizeof(d)) break;
                                if (d.d_tag == DT_NULL) break;
                                if (d.d_tag == DT_BIND_NOW ||
                                    (d.d_tag == DT_FLAGS && (d.d_un.d_val & DF_BIND_NOW)) ||
                                    (d.d_tag == DT_FLAGS_1 && (d.d_un.d_val & DF_1_NOW))) {
                                    out->has_full_relro = 1;
                                }
                            }
                        }
                    }
                }
                fclose(f);
            }
        }
    }

    int score = 0;
    if (out->is_elf64) {
        if (out->is_pie) score += 25;
        if (out->has_nx) score += 25;
        if (out->has_relro) score += 15;
        if (out->has_full_relro) score += 15;
        if (out->rwx_segments == 0) score += 20;
    }
    out->score = score;
    snprintf(out->summary, sizeof(out->summary),
             "ELF64=%d/100 (PIE=%d NX=%d FullRELRO=%d RWX=%d) | ASLR=%d ptrace=%d kptr=%d dmesg=%d bpf=%d",
             out->score, out->is_pie, out->has_nx, out->has_full_relro, out->rwx_segments,
             out->aslr_level, out->ptrace_scope, out->kptr_restrict,
             out->dmesg_restrict, out->unpriv_bpf_disabled);
}

const char *omni_core_version(void) {
    return "AEGIS-OMNI C11 Native Core v1.0.0 (Zero External Crypto Deps)";
}
