/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Multi-Province NetKeeper / ShanXun / YiXun pppd 2.5+ Plugin & Standalone CLI
 * Cross-architecture clean-room implementation (x86_64 / aarch64 / armv7).
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "campus_md5.h"

/* ---------------- Province Table ---------------- */
typedef struct {
	const char *name;
	const char *radius;
	char prefix1;
	int mode; /* 0 = standard sxplugin, 1 = nk4 (prefix '\r'+'1'), 2 = hainan (prefix '\r'+'\n' + hex) */
} nk_profile_t;

static const nk_profile_t nk_profiles[] = {
	{ "chongqing",         "cqxinliradius002",                  '\n', 0 },
	{ "chongqing0094",     "xianxinli1radius",                  '\n', 0 },
	{ "chongqing4",        "xianxinli1radiusGJxDpkZLtSEFarOM",  '1',  1 },
	{ "hubei",             "hubtxinli01",                       '\n', 0 },
	{ "zhejiang_xiaoyuan", "singlenet01",                       '\n', 0 },
	{ "zhejiang_qiye",     "zjxinlisx02",                       '\n', 0 },
	{ "shandong",          "shandongmobile13",                  '\n', 0 },
	{ "shandong49",        "",                                  '\n', 0 },
	{ "hebei",             "hebeicncxinli002",                  '\n', 0 },
	{ "shanxi",            "sh_xi@xiaoyuan01",                  '\n', 0 },
	{ "gansu",             "xiaoyuanyixun001",                  '\n', 0 },
	{ "ningxia",           "n_x@xiaoyuanwang",                  '\n', 0 },
	{ "xinjiang",          "xinjiang@0724",                     '\n', 0 },
	{ "qinghai",           "shd@xiaoyuan0002",                  '\n', 0 },
	{ "hainan",            "hainanxinli001",                    '\n', 2 },
	{ NULL, NULL, 0, 0 }
};

static const nk_profile_t *nk_find_profile(const char *name) {
	if (!name || !*name) return &nk_profiles[0];
	for (int i = 0; nk_profiles[i].name != NULL; i++) {
		if (strcmp(nk_profiles[i].name, name) == 0)
			return &nk_profiles[i];
	}
	return NULL;
}

static void nk_generate_pin(const char *raw_user, const char *radius, char prefix1,
                            int mode, time_t ts, char *out, size_t out_sz) {
	uint8_t temp[32] = {0};
	uint8_t time_byte[4];
	uint8_t after_md5[16];
	uint8_t time_hash[4];
	uint8_t pin27[6];
	char md501[3];
	md5_ctx_t md5;

	uint32_t tdiv5 = (uint32_t)(ts / 5);
	for (int i = 0; i < 4; i++)
		time_byte[i] = (uint8_t)((tdiv5 >> (8 * (3 - i))) & 0xff);

	size_t user_len = strlen(raw_user);
	size_t prefix_len = mode == 2 ? 14 : 10;
	if (out_sz <= prefix_len || user_len >= out_sz - prefix_len) {
		if (out_sz)
			out[0] = '\0';
		return;
	}

	/* Stream the full user prefix and RADIUS value without truncation. */
	md5_init(&md5);
	md5_update(&md5, time_byte, sizeof(time_byte));
	md5_update(&md5, (const uint8_t *)raw_user, strcspn(raw_user, "@"));
	md5_update(&md5, (const uint8_t *)radius, strlen(radius));
	md5_final(after_md5, &md5);

	snprintf(md501, sizeof(md501), "%x%x", (after_md5[0] >> 4) & 0xf, after_md5[0] & 0xf);

	uint8_t tb_copy[4];
	memcpy(tb_copy, time_byte, 4);
	for (int i = 0; i < 32; i++) {
		temp[i] = tb_copy[(31 - i) / 8] & 1;
		tb_copy[(31 - i) / 8] >>= 1;
	}
	for (int i = 0; i < 4; i++) {
		time_hash[i] = (uint8_t)(
			temp[i] * 128 + temp[4 + i] * 64 + temp[8 + i] * 32 +
			temp[12 + i] * 16 + temp[16 + i] * 8 + temp[20 + i] * 4 +
			temp[24 + i] * 2 + temp[28 + i]);
	}

	if (mode == 2) {
		/* Hainan sxplugin hex PIN format: \r\n + 8-hex(time_hash) + 4-hex(md5[0..1]) + raw_user */
		snprintf(out, out_sz, "\r%c%02x%02x%02x%02x%02x%02x",
			prefix1,
			time_hash[0], time_hash[1], time_hash[2], time_hash[3],
			after_md5[0], after_md5[1]);
		memcpy(out + prefix_len, raw_user, user_len + 1);
		return;
	}

	temp[1] = (uint8_t)((time_hash[0] & 3) << 4);
	temp[0] = (uint8_t)((time_hash[0] >> 2) & 0x3f);
	temp[2] = (uint8_t)((time_hash[1] & 0x0f) << 2);
	temp[1] = (uint8_t)(((time_hash[1] >> 4) & 0x0f) + temp[1]);
	temp[3] = (uint8_t)(time_hash[2] & 0x3f);
	temp[2] = (uint8_t)(((time_hash[2] >> 6) & 3) + temp[2]);
	temp[5] = (uint8_t)((time_hash[3] & 3) << 4);
	temp[4] = (uint8_t)((time_hash[3] >> 2) & 0x3f);

	for (int i = 0; i < 6; i++) {
		pin27[i] = (uint8_t)(temp[i] + 0x20);
		if (pin27[i] >= 0x40) pin27[i]++;
	}

	out[0] = '\r';
	out[1] = prefix1;
	memcpy(out + 2, pin27, 6);
	out[8] = md501[0];
	out[9] = md501[1];
	memcpy(out + prefix_len, raw_user, user_len + 1);
}

#ifdef STANDALONE_CLI
int main(int argc, char **argv) {
	if (argc == 2 && strcmp(argv[1], "--list") == 0) {
		for (int i = 0; nk_profiles[i].name != NULL; i++)
			puts(nk_profiles[i].name);
		return 0;
	}
	if (argc < 3 || argc > 4) {
		fprintf(stderr, "Usage: %s <province|custom:RADIUS> <username> [timestamp]\n", argv[0]);
		fprintf(stderr, "       %s --list\n", argv[0]);
		return 1;
	}
	const char *prov = argv[1];
	const char *uname = argv[2];
	time_t ts = time(NULL);
	if (argc == 4) {
		char *end;
		errno = 0;
		long long value = strtoll(argv[3], &end, 10);
		if (errno || end == argv[3] || *end || value < 0 ||
		    value / 5 > UINT32_MAX || (time_t)value != value) {
			fprintf(stderr, "Invalid timestamp\n");
			return 2;
		}
		ts = (time_t)value;
	}

	const char *radius = NULL;
	char prefix1 = '\n';
	int mode = 0;
	if (strncmp(prov, "custom:", 7) == 0) {
		radius = prov + 7;
	} else {
		const nk_profile_t *p = nk_find_profile(prov);
		if (!p) {
			fprintf(stderr, "Unknown province: %s\n", prov);
			return 2;
		}
		radius = p->radius;
		prefix1 = p->prefix1;
		mode = p->mode;
	}

	char pin[256] = {0};
	nk_generate_pin(uname, radius, prefix1, mode, ts, pin, sizeof(pin));
	if (!pin[0]) {
		fprintf(stderr, "Username too long for PIN buffer\n");
		return 2;
	}
	for (size_t i = 0; pin[i] != '\0'; i++) {
		unsigned char c = (unsigned char)pin[i];
		if (c == '\r') fputs("\\r", stdout);
		else if (c == '\n') fputs("\\n", stdout);
		else if (c < 0x20 || c >= 0x7f) printf("\\x%02x", c);
		else putchar(c);
	}
	putchar('\n');
	return 0;
}
#else
/* ---------------- pppd 2.5+ Plugin Entry ---------------- */
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <pppd/pppd.h>
#include <pppd/options.h>
#include <pppd/upap.h>
#include <pppd/chap.h>

extern char user[MAXNAMELEN];
extern char passwd[MAXSECRETLEN];
extern char our_name[MAXNAMELEN];

char pppd_version[] = PPPD_VERSION;

static char opt_province[64] = "chongqing";
static char opt_radius[128] = "";
static char opt_prefix[8] = "";
static char opt_rawuser[MAXNAMELEN] = "";
static char opt_passfile[256] = "";

static struct option nk_options[] = {
	{ "nk_province", o_string, opt_province, "NetKeeper province preset",
	  OPT_STATIC, NULL, sizeof(opt_province) - 1, 0, NULL, 0, 0 },
	{ "nk_radius", o_string, opt_radius, "Custom NetKeeper RADIUS secret",
	  OPT_STATIC, NULL, sizeof(opt_radius) - 1, 0, NULL, 0, 0 },
	{ "nk_prefix", o_string, opt_prefix, "Custom NetKeeper 2nd prefix byte",
	  OPT_STATIC, NULL, sizeof(opt_prefix) - 1, 0, NULL, 0, 0 },
	{ "nk_rawuser", o_string, opt_rawuser, "Original unencrypted NetKeeper username",
	  OPT_STATIC, NULL, sizeof(opt_rawuser) - 1, 0, NULL, 0, 0 },
	{ "nk_passfile", o_string, opt_passfile, "Path to 0600 NetKeeper password file",
	  OPT_STATIC, NULL, sizeof(opt_passfile) - 1, 0, NULL, 0, 0 },
	{ NULL, 0, NULL, NULL, 0, NULL, 0, 0, NULL, 0, 0 }
};

static int nk_check(void) {
	return 1;
}

static int nk_read_passfile(char *out, size_t out_sz) {
	if (opt_passfile[0] == '\0' || !out || out_sz == 0) return 0;
	int fd = open(opt_passfile, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
	if (fd < 0) return 0;
	struct stat st;
	ssize_t n = -1;
	if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
	    (st.st_mode & 0777) == 0600 && st.st_nlink == 1 && st.st_size > 0 && (uintmax_t)st.st_size <= out_sz) {
		n = read(fd, out, out_sz);
	}
	close(fd);
	if (n <= 0 || n != st.st_size || memchr(out, '\0', (size_t)n)) return 0;
	if (out[n - 1] == '\n') n--;
	if (n > 0 && out[n - 1] == '\r') n--;
	if (!n || (size_t)n == out_sz) return 0;
	out[n] = '\0';
	return strcspn(out, "\r\n") == (size_t)n;
}

static int nk_fill_credentials(char *u, char *p, const char *proto_tag) {
	const char *base_user = (opt_rawuser[0] != '\0') ? opt_rawuser : (u && u[0] ? u : user);
	const nk_profile_t *prof = nk_find_profile(opt_province);
	if (!prof && !opt_radius[0]) {
		error("campus_netkeeper: unknown province");
		return -1;
	}
	const char *radius = prof ? prof->radius : "";
	char prefix1 = prof ? prof->prefix1 : '\n';
	int mode = prof ? prof->mode : 0;
	if (opt_radius[0])
		radius = opt_radius;
	if (opt_prefix[0] != '\0')
		prefix1 = opt_prefix[0];

	char pin[MAXNAMELEN] = {0};
	int result = -1;
	nk_generate_pin(base_user, radius, prefix1, mode, time(NULL), pin, sizeof(pin));
	if (pin[0] == '\0') {
		error("campus_netkeeper: raw username too long for PIN buffer");
		goto cleanup;
	}

	/* nk_generate_pin rejects overflow and always terminates a successful PIN. */
	const size_t pin_len = strlen(pin);
	if (u)
		memcpy(u, pin, pin_len + 1);
	memcpy(user, pin, pin_len + 1);
	/* pppd 2.5+ CHAP caches cs->name = our_name in chap_auth_with_peer() before
	 * chap_passwd_hook() runs; update our_name in-place so CHAP_RESPONSE sends the dynamic PIN. */
	memcpy(our_name, pin, pin_len + 1);

	/* Write passfile password ONLY into callback buffer `p` (never global `passwd`),
	 * because pppd 2.5+ auth.c skips chap_passwd_hook on re-challenges if global passwd[0] != 0. */
	if (p) {
		if (!opt_passfile[0] && passwd[0] != '\0') {
			memmove(p, passwd, strlen(passwd) + 1);
		} else if (!nk_read_passfile(p, MAXSECRETLEN)) {
			for (size_t i = 0; i < MAXSECRETLEN; i++)
				((volatile char *)p)[i] = 0;
			error("campus_netkeeper: missing or unreadable password");
			goto cleanup;
		}
	}

	info("campus_netkeeper: generated %s PIN for province=%s (len=%zu)", proto_tag, opt_province, pin_len);
	result = 0;
cleanup:
	for (size_t i = 0; i < sizeof(pin); i++)
		((volatile char *)pin)[i] = 0;
	return result;
}

/* pppd PAP hook contract: return 1 on success */
static int nk_pap_passwd_cb(char *u, char *p) {
	return nk_fill_credentials(u, p, "PAP") == 0 ? 1 : -1;
}

/* pppd CHAP hook contract (pppd 2.5+ chap.h): return 0 on success */
static int nk_chap_passwd_cb(char *u, char *p) {
	return nk_fill_credentials(u, p, "CHAP");
}

void plugin_init(void) {
	info("campus_netkeeper: initializing pppd %s multi-province NetKeeper plugin (PAP+CHAP)", pppd_version);
	ppp_add_options(nk_options);
	pap_check_hook = nk_check;
	chap_check_hook = nk_check;
	pap_passwd_hook = nk_pap_passwd_cb;
	chap_passwd_hook = nk_chap_passwd_cb;
}
#endif
