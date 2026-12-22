// SPDX-License-Identifier: GPL-2.0-or-later
/* Shared factory partition and per-board PON identity defaults. */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pon-defaults.h"

struct board_profile {
	const char *prefix;
	const char *vendor_id;
	const char *oam_model;
	const char *equipment_id;
	const char *hardware_version;
	const char *software_version;
	uint8_t omcc_version;
};

static const struct board_profile board_profiles[] = {
	{ "tianyi,tyfza1", "TYZD", "FZA1", "TYFZA1", "V1.0.0", "V1.0.4", 0x80 },
	{ "tianyi,tyfca1", "TYZD", "FCA1", "TYFCA1", "V1.0.0", "V1.0.4", 0x80 },
	{ "youhua,pt1500-h01", "YHTC", "1500", "PT1500-H01", "PT1500R_V01", "V6.05.1001", 0xb0 },
	{ "youhua,pt1500", "YHTC", "1500", "PT1500-H10", "PT1500R_V01", "V6.05.1001", 0xb0 },
	{ "youhua,pt1570", "YHTC", "1570", "PT1570-H10-C", "V21.13.22", "3.04.15722U01", 0xb0 },
};

static bool read_trimmed(const char *path, char *out, size_t capacity)
{
	FILE *stream;
	size_t len;

	out[0] = '\0';
	if (!path || !path[0] || capacity < 2)
		return false;
	stream = fopen(path, "r");
	if (!stream)
		return false;
	if (!fgets(out, (int)capacity, stream)) {
		fclose(stream);
		out[0] = '\0';
		return false;
	}
	fclose(stream);
	len = strlen(out);
	while (len && (out[len - 1] == '\n' || out[len - 1] == '\r' ||
		       out[len - 1] == ' ' || out[len - 1] == '\t'))
		out[--len] = '\0';
	return len > 0;
}

static bool read_factory_attr(const char *sysfs_dir, const char *attr,
			      char *out, size_t capacity)
{
	char path[512];

	if (!sysfs_dir || !sysfs_dir[0])
		return false;
	if (snprintf(path, sizeof(path), "%s/%s", sysfs_dir, attr) >= (int)sizeof(path))
		return false;
	return read_trimmed(path, out, capacity);
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

bool pon_vendor_from_serial(const char *serial, char out[5])
{
	size_t len, i;

	out[0] = '\0';
	if (!serial)
		return false;
	len = strlen(serial);
	if (len == 12) {
		for (i = 0; i < 4; i++) {
			unsigned char c = (unsigned char)serial[i];

			if (c < 0x21 || c > 0x7e)
				return false;
			out[i] = (char)c;
		}
		out[4] = '\0';
		return true;
	}
	if (len == 16) {
		for (i = 0; i < 4; i++) {
			int hi = hex_nibble(serial[i * 2]);
			int lo = hex_nibble(serial[i * 2 + 1]);
			unsigned char b;

			if (hi < 0 || lo < 0)
				return false;
			b = (unsigned char)((hi << 4) | lo);
			if (b < 0x21 || b > 0x7e)
				return false;
			out[i] = (char)b;
		}
		out[4] = '\0';
		return true;
	}
	return false;
}

bool pon_parse_omcc_version(const char *text, uint8_t *out)
{
	unsigned long val;
	char *end = NULL;
	int base = 10;

	if (!text || !text[0])
		return false;
	if (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
		if (!text[2])
			return false;
		base = 16;
	}
	val = strtoul(text, &end, base);
	if (!end || *end != '\0' || val < 0x80 || val > 0xb4)
		return false;
	if (out)
		*out = (uint8_t)val;
	return true;
}

bool pon_parse_omci_psk(const char *text, uint8_t out[16])
{
	size_t i;

	if (out)
		memset(out, 0, 16);
	if (!text || strlen(text) != 32)
		return false;
	for (i = 0; i < 16; i++) {
		int hi = hex_nibble(text[i * 2]);
		int lo = hex_nibble(text[i * 2 + 1]);

		if (hi < 0 || lo < 0) {
			if (out)
				memset(out, 0, 16);
			return false;
		}
		if (out)
			out[i] = (uint8_t)((hi << 4) | lo);
	}
	return true;
}

static void set_fallback(char *dst, size_t capacity, const char *value)
{
	if (!dst[0] && value && value[0])
		snprintf(dst, capacity, "%s", value);
}

void pon_load_identity_defaults(const char *sysfs_dir, const char *board_path,
				const char *firmware_version,
				struct pon_identity_defaults *out)
{
	char board[128] = {}, serial[32] = {}, omcc_text[32] = {};
	const struct board_profile *matched = NULL;
	size_t i;

	memset(out, 0, sizeof(*out));
	if (!sysfs_dir)
		sysfs_dir = PON_DEFAULT_SYSFS_DIR;
	if (!board_path)
		board_path = PON_DEFAULT_BOARD_PATH;

	/* 1. Factory partition attributes take precedence over board fallbacks. */
	read_factory_attr(sysfs_dir, "factory_vendor_id",
			  out->vendor_id, sizeof(out->vendor_id));
	if (!out->vendor_id[0] &&
	    read_factory_attr(sysfs_dir, "factory_serial_number",
			      serial, sizeof(serial))) {
		char derived[5];

		if (pon_vendor_from_serial(serial, derived))
			snprintf(out->vendor_id, sizeof(out->vendor_id), "%s", derived);
	}
	read_factory_attr(sysfs_dir, "factory_oam_model",
			  out->oam_model, sizeof(out->oam_model));
	read_factory_attr(sysfs_dir, "factory_equipment_id",
			  out->equipment_id, sizeof(out->equipment_id));
	read_factory_attr(sysfs_dir, "factory_hardware_version",
			  out->hardware_version, sizeof(out->hardware_version));
	read_factory_attr(sysfs_dir, "factory_software_version",
			  out->software_version, sizeof(out->software_version));
	if (read_factory_attr(sysfs_dir, "factory_omcc_version",
			      omcc_text, sizeof(omcc_text)))
		(void)pon_parse_omcc_version(omcc_text, &out->omcc_version);

	/* 2. Board-specific stock fallback for older factory partitions. */
	if (read_trimmed(board_path, board, sizeof(board))) {
		for (i = 0; i < sizeof(board_profiles) / sizeof(board_profiles[0]); i++) {
			if (!strncmp(board, board_profiles[i].prefix,
				     strlen(board_profiles[i].prefix))) {
				matched = &board_profiles[i];
				break;
			}
		}
	}
	if (matched) {
		set_fallback(out->vendor_id, sizeof(out->vendor_id), matched->vendor_id);
		set_fallback(out->oam_model, sizeof(out->oam_model), matched->oam_model);
		set_fallback(out->equipment_id, sizeof(out->equipment_id), matched->equipment_id);
		set_fallback(out->hardware_version, sizeof(out->hardware_version),
			     matched->hardware_version);
		set_fallback(out->software_version, sizeof(out->software_version),
			     matched->software_version);
		if (!out->omcc_version)
			out->omcc_version = matched->omcc_version;
	}

	/* 3. Generic legal ASCII fallback so CTC/OMCI never emit all-zero identity. */
	set_fallback(out->vendor_id, sizeof(out->vendor_id), "OWRT");
	set_fallback(out->oam_model, sizeof(out->oam_model), "9617");
	set_fallback(out->equipment_id, sizeof(out->equipment_id), "RTL9617C");
	set_fallback(out->hardware_version, sizeof(out->hardware_version), "RTL9617C");
	set_fallback(out->software_version, sizeof(out->software_version),
		     firmware_version && firmware_version[0] ? firmware_version : "0.11.0");
	if (!out->omcc_version)
		out->omcc_version = 0xb0;
}
