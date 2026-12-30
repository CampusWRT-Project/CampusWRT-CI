/* SPDX-License-Identifier: MIT */
/*
 * Clean-Room Srun 4000 / 4K ({SRBX1}) Portal Cryptographic Signer CLI
 * Computes Srun xEncode + custom Base64 info ({SRBX1}...), HMAC-MD5 password,
 * and SHA-1 chksum across x86_64 & ARM with zero external library dependencies.
 *
 * Usage: campus-srun-sign <token> <username> <password> <ip> [ac_id]
 * Output (tab-separated): <hmd5>\t<info>\t<chksum>
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "campus_md5.h"

static void hmac_md5_hex(const uint8_t *key, size_t key_len,
                         const uint8_t *msg, size_t msg_len, char out_hex[33]) {
	uint8_t k_pad[64] = {0};
	uint8_t tk[16];
	if (key_len > 64) {
		md5_ctx_t tctx;
		md5_init(&tctx);
		md5_update(&tctx, key, key_len);
		md5_final(tk, &tctx);
		memcpy(k_pad, tk, 16);
	} else {
		memcpy(k_pad, key, key_len);
	}

	uint8_t ipad[64], opad[64], inner[16], outer[16];
	for (int i = 0; i < 64; i++) {
		ipad[i] = k_pad[i] ^ 0x36;
		opad[i] = k_pad[i] ^ 0x5c;
	}

	md5_ctx_t ictx, octx;
	md5_init(&ictx);
	md5_update(&ictx, ipad, 64);
	md5_update(&ictx, msg, msg_len);
	md5_final(inner, &ictx);

	md5_init(&octx);
	md5_update(&octx, opad, 64);
	md5_update(&octx, inner, 16);
	md5_final(outer, &octx);

	for (int i = 0; i < 16; i++)
		snprintf(out_hex + i * 2, 3, "%02x", outer[i]);
	out_hex[32] = '\0';
}

/* ---------------- Minimal RFC 3174 SHA-1 ---------------- */
typedef struct {
	uint32_t state[5];
	uint64_t bit_count;
	uint8_t buffer[64];
} sha1_ctx_t;

static void sha1_transform(uint32_t state[5], const uint8_t block[64]) {
	uint32_t w[80];
	for (int i = 0; i < 16; i++) {
		w[i] = ((uint32_t)block[i*4] << 24) | ((uint32_t)block[i*4+1] << 16) |
		       ((uint32_t)block[i*4+2] << 8) | ((uint32_t)block[i*4+3]);
	}
	for (int i = 16; i < 80; i++)
		w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);

	uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
	for (int i = 0; i < 80; i++) {
		uint32_t f, k;
		if (i < 20)      { f = (b & c) | ((~b) & d);          k = 0x5A827999; }
		else if (i < 40) { f = b ^ c ^ d;                     k = 0x6ED9EBA1; }
		else if (i < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8F1BBCDC; }
		else             { f = b ^ c ^ d;                     k = 0xCA62C1D6; }
		uint32_t temp = rol32(a, 5) + f + e + k + w[i];
		e = d; d = c; c = rol32(b, 30); b = a; a = temp;
	}
	state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

static void sha1_hex(const uint8_t *data, size_t len, char out_hex[41]) {
	sha1_ctx_t ctx;
	ctx.state[0] = 0x67452301;
	ctx.state[1] = 0xEFCDAB89;
	ctx.state[2] = 0x98BADCFE;
	ctx.state[3] = 0x10325476;
	ctx.state[4] = 0xC3D2E1F0;
	ctx.bit_count = (uint64_t)len * 8;

	size_t i = 0;
	while (i + 64 <= len) {
		sha1_transform(ctx.state, data + i);
		i += 64;
	}
	size_t rem = len - i;
	memset(ctx.buffer, 0, 64);
	if (rem > 0)
		memcpy(ctx.buffer, data + i, rem);
	ctx.buffer[rem] = 0x80;
	if (rem >= 56) {
		sha1_transform(ctx.state, ctx.buffer);
		memset(ctx.buffer, 0, 64);
	}
	for (int j = 0; j < 8; j++)
		ctx.buffer[56 + j] = (uint8_t)((ctx.bit_count >> (56 - j * 8)) & 0xff);
	sha1_transform(ctx.state, ctx.buffer);

	for (int j = 0; j < 5; j++)
		snprintf(out_hex + j * 8, 9, "%08x", ctx.state[j]);
	out_hex[40] = '\0';
}

/* ---------------- Srun xEncode & Custom Base64 ({SRBX1}) ---------------- */
static const char SRUN_B64_ALPHA[65] =
	"LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA";

static size_t srun_sencode(const uint8_t *msg, size_t len, int include_len, uint32_t *out) {
	size_t words = (len + 3) / 4;
	for (size_t i = 0; i < words; i++)
		out[i] = 0;
	for (size_t i = 0; i < len; i++)
		out[i >> 2] |= ((uint32_t)msg[i]) << ((i & 3) * 8);
	if (include_len) {
		out[words] = (uint32_t)len;
		words++;
	}
	return words;
}

static size_t srun_xencode(const uint8_t *msg, size_t msg_len,
                           const uint8_t *key, size_t key_len,
                           uint8_t *out_bytes) {
	if (msg_len == 0) return 0;
	uint32_t v[512] = {0};
	uint32_t k[64] = {0};

	size_t v_len = srun_sencode(msg, msg_len, 1, v);
	srun_sencode(key, key_len, 0, k);

	size_t n = v_len - 1;
	uint32_t z = v[n], y = v[0];
	const uint32_t delta = 0x9E3779B9u; /* 0x86014019 | 0x183639A0 */
	uint32_t q = (uint32_t)(6 + 52 / (n + 1));
	uint32_t d = 0;

	while (q-- > 0) {
		d += delta;
		uint32_t e = (d >> 2) & 3;
		for (size_t p = 0; p <= n; p++) {
			y = v[(p + 1) % (n + 1)];
			uint32_t m = (z >> 5) ^ (y << 2);
			m += ((y >> 3) ^ (z << 4)) ^ (d ^ y);
			m += k[(p & 3) ^ e] ^ z;
			z = v[p] = v[p] + m;
		}
	}

	size_t out_len = v_len * 4;
	for (size_t i = 0; i < v_len; i++) {
		out_bytes[i*4]     = (uint8_t)(v[i] & 0xff);
		out_bytes[i*4 + 1] = (uint8_t)((v[i] >> 8) & 0xff);
		out_bytes[i*4 + 2] = (uint8_t)((v[i] >> 16) & 0xff);
		out_bytes[i*4 + 3] = (uint8_t)((v[i] >> 24) & 0xff);
	}
	return out_len;
}

static void srun_base64(const uint8_t *in, size_t len, char *out) {
	size_t pos = 0;
	for (size_t i = 0; i < len; i += 3) {
		size_t rem = len - i;
		uint32_t b10 = ((uint32_t)in[i] << 16) |
		               (rem > 1 ? ((uint32_t)in[i + 1] << 8) : 0) |
		               (rem > 2 ? ((uint32_t)in[i + 2]) : 0);
		out[pos++] = SRUN_B64_ALPHA[(b10 >> 18) & 0x3f];
		out[pos++] = SRUN_B64_ALPHA[(b10 >> 12) & 0x3f];
		out[pos++] = (rem > 1) ? SRUN_B64_ALPHA[(b10 >> 6) & 0x3f] : '=';
		out[pos++] = (rem > 2) ? SRUN_B64_ALPHA[b10 & 0x3f] : '=';
	}
	out[pos] = '\0';
}

static int json_escape(const char *src, char *dst, size_t dst_sz) {
	size_t j = 0;
	for (size_t i = 0; src[i] != '\0'; i++) {
		unsigned char c = (unsigned char)src[i];
		/* Never silently change a field that is also signed verbatim. */
		if (c < 0x20 || j + 2 >= dst_sz)
			return 0;
		if (c == '"' || c == '\\')
			dst[j++] = '\\';
		dst[j++] = (char)c;
	}
	dst[j] = '\0';
	return 1;
}

static void secure_zero(void *ptr, size_t len) {
	volatile unsigned char *p = (volatile unsigned char *)ptr;
	while (len--) {
		*p++ = 0;
	}
}

int main(int argc, char **argv) {
	if (argc < 5 || argc > 6) {
		fprintf(stderr, "Usage: %s <token> <username> <password|-> <ip> [ac_id] (password '-' reads SRUN_PASS env)\n", argv[0]);
		return 1;
	}
	const char *token = argv[1];
	const char *user  = argv[2];
	const char *pass  = argv[3];
	if (strcmp(pass, "-") == 0) {
		pass = getenv("SRUN_PASS");
		if (!pass) {
			fprintf(stderr, "SRUN_PASS is not set\n");
			return 2;
		}
	}
	const char *ip    = argv[4];
	const char *ac_id = (argc >= 6 && argv[5][0] != '\0') ? argv[5] : "1";

	if (strlen(token) > 128 || strlen(user) > 256 || strlen(pass) > 256 || strlen(ip) > 64 || strlen(ac_id) > 32) {
		fprintf(stderr, "Input exceeds maximum field bounds\n");
		return 2;
	}

	char u_esc[520], p_esc[520], ip_esc[136], ac_esc[72];
	if (!json_escape(user, u_esc, sizeof(u_esc)) ||
	    !json_escape(pass, p_esc, sizeof(p_esc)) ||
	    !json_escape(ip, ip_esc, sizeof(ip_esc)) ||
	    !json_escape(ac_id, ac_esc, sizeof(ac_esc))) {
		secure_zero(p_esc, sizeof(p_esc));
		fprintf(stderr, "Invalid JSON field\n");
		return 2;
	}

	char json[1536];
	int jlen = snprintf(json, sizeof(json),
		"{\"username\":\"%s\",\"password\":\"%s\",\"ip\":\"%s\",\"acid\":\"%s\",\"enc_ver\":\"srun_bx1\"}",
		u_esc, p_esc, ip_esc, ac_esc);
	if (jlen <= 0 || (size_t)jlen >= sizeof(json)) {
		secure_zero(p_esc, sizeof(p_esc));
		secure_zero(json, sizeof(json));
		fprintf(stderr, "JSON serialization overflow\n");
		return 2;
	}

	uint8_t xbuf[2048];
	size_t xlen = srun_xencode((const uint8_t *)json, (size_t)jlen,
	                           (const uint8_t *)token, strlen(token), xbuf);

	char info[3072];
	memcpy(info, "{SRBX1}", 7);
	srun_base64(xbuf, xlen, info + 7);
	secure_zero(xbuf, sizeof(xbuf));

	char hmd5[33];
	/* Srun JS md5(password, token) => RFC 2104 HMAC-MD5(key=token, msg=password) */
	hmac_md5_hex((const uint8_t *)token, strlen(token),
	             (const uint8_t *)pass, strlen(pass), hmd5);

	char chk_buf[4096];
	int clen = snprintf(chk_buf, sizeof(chk_buf),
		"%s%s%s%s%s%s%s%s%s200%s1%s%s",
		token, user, token, hmd5, token, ac_id, token, ip, token, token, token, info);
	int result = 2;
	if (clen <= 0 || (size_t)clen >= sizeof(chk_buf)) {
		fprintf(stderr, "Checksum buffer overflow\n");
		goto cleanup;
	}

	char chksum[41];
	sha1_hex((const uint8_t *)chk_buf, (size_t)clen, chksum);

	if (printf("%s\t%s\t%s\n", hmd5, info, chksum) >= 0 && fflush(stdout) == 0)
		result = 0;
	secure_zero(chksum, sizeof(chksum));
cleanup:
	secure_zero(hmd5, sizeof(hmd5));
	secure_zero(info, sizeof(info));
	secure_zero(p_esc, sizeof(p_esc));
	secure_zero(json, sizeof(json));
	secure_zero(chk_buf, sizeof(chk_buf));
	return result;
}
