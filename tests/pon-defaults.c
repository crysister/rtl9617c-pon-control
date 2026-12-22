// SPDX-License-Identifier: GPL-2.0-or-later
/* Regression test for factory > board-default > generic identity resolution. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pon-defaults.h"

static void write_file(const char *dir, const char *name, const char *content)
{
	char path[512];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	f = fopen(path, "w");
	assert(f != NULL);
	fputs(content, f);
	assert(fclose(f) == 0);
}

static void remove_file(const char *dir, const char *name)
{
	char path[512];

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	unlink(path);
}

int main(void)
{
	char sysfs_tmpl[] = "/tmp/pon-def-sysfs-XXXXXX";
	char board_tmpl[] = "/tmp/pon-def-board-XXXXXX";
	char *sysfs_dir = mkdtemp(sysfs_tmpl);
	char *board_dir = mkdtemp(board_tmpl);
	char board_path[512];
	struct pon_identity_defaults def;
	uint8_t omcc = 0;
	uint8_t psk[16];
	char vendor[5];

	assert(sysfs_dir != NULL && board_dir != NULL);
	snprintf(board_path, sizeof(board_path), "%s/board_name", board_dir);

	/* 1) OMCC version parser boundaries. */
	assert(pon_parse_omcc_version("0x80", &omcc) && omcc == 0x80);
	assert(pon_parse_omcc_version("0x86", &omcc) && omcc == 0x86);
	assert(pon_parse_omcc_version("0xB2", &omcc) && omcc == 0xb2);
	assert(pon_parse_omcc_version("128", &omcc) && omcc == 0x80);
	assert(pon_parse_omcc_version("180", &omcc) && omcc == 0xb4);
	assert(!pon_parse_omcc_version("0x00", &omcc));
	assert(!pon_parse_omcc_version("0x7f", &omcc));
	assert(!pon_parse_omcc_version("0xb5", &omcc));
	assert(!pon_parse_omcc_version("", &omcc));
	assert(!pon_parse_omcc_version("0x", &omcc));
	assert(!pon_parse_omcc_version("bad", &omcc));

	/* 1b) OMCI PSK parser accepts 32 hex chars and zeroes out on any invalid input. */
	memset(psk, 0xaa, sizeof(psk));
	assert(pon_parse_omci_psk("0102030405060708090a0b0c0d0e0fA0", psk));
	assert(psk[0] == 0x01 && psk[14] == 0x0f && psk[15] == 0xa0);
	memset(psk, 0xaa, sizeof(psk));
	assert(!pon_parse_omci_psk("", psk));
	assert(psk[0] == 0 && psk[15] == 0);
	memset(psk, 0xaa, sizeof(psk));
	assert(!pon_parse_omci_psk("01020304", psk));
	assert(psk[0] == 0 && psk[15] == 0);
	memset(psk, 0xaa, sizeof(psk));
	assert(!pon_parse_omci_psk("0102030405060708090a0b0c0d0e0f00ff", psk));
	assert(psk[0] == 0 && psk[15] == 0);
	memset(psk, 0xaa, sizeof(psk));
	assert(!pon_parse_omci_psk("0102030405060708090a0b0c0d0e0fZZ", psk));
	assert(psk[0] == 0 && psk[15] == 0);
	assert(!pon_parse_omci_psk(NULL, psk));

	/* 2) Serial-to-vendor helper supports both 12-char ASCII+hex and 16-char hex. */
	assert(pon_vendor_from_serial("YHTC12345678", vendor) && !strcmp(vendor, "YHTC"));
	assert(pon_vendor_from_serial("5948544312345678", vendor) && !strcmp(vendor, "YHTC"));
	assert(!pon_vendor_from_serial("short", vendor));

	/* 3) Factory partition attributes take precedence over board defaults. */
	write_file(board_dir, "board_name", "tianyi,tyfza1-2p5g\n");
	write_file(sysfs_dir, "factory_vendor_id", "CUST\n");
	write_file(sysfs_dir, "factory_oam_model", "M999\n");
	write_file(sysfs_dir, "factory_equipment_id", "EQ-CUSTOM\n");
	write_file(sysfs_dir, "factory_hardware_version", "HW-2.0\n");
	write_file(sysfs_dir, "factory_software_version", "SW-9.9\n");
	write_file(sysfs_dir, "factory_omcc_version", "0xa3\n");
	pon_load_identity_defaults(sysfs_dir, board_path, "0.11.0", &def);
	assert(!strcmp(def.vendor_id, "CUST"));
	assert(!strcmp(def.oam_model, "M999"));
	assert(!strcmp(def.equipment_id, "EQ-CUSTOM"));
	assert(!strcmp(def.hardware_version, "HW-2.0"));
	assert(!strcmp(def.software_version, "SW-9.9"));
	assert(def.omcc_version == 0xa3);

	/* 4) Legacy factory (only factory_serial_number) derives vendor_id and falls back to board. */
	remove_file(sysfs_dir, "factory_vendor_id");
	remove_file(sysfs_dir, "factory_oam_model");
	remove_file(sysfs_dir, "factory_equipment_id");
	remove_file(sysfs_dir, "factory_hardware_version");
	remove_file(sysfs_dir, "factory_software_version");
	remove_file(sysfs_dir, "factory_omcc_version");
	write_file(sysfs_dir, "factory_serial_number", "TYZDD0046AB9\n");
	pon_load_identity_defaults(sysfs_dir, board_path, "0.11.0", &def);
	assert(!strcmp(def.vendor_id, "TYZD"));
	assert(!strcmp(def.oam_model, "FZA1"));
	assert(!strcmp(def.equipment_id, "TYFZA1"));
	assert(!strcmp(def.hardware_version, "V1.0.0"));
	assert(!strcmp(def.software_version, "V1.0.4"));
	assert(def.omcc_version == 0x80);

	/* 5) PT1500 board fallback with 16-char hex factory serial. */
	write_file(board_dir, "board_name", "youhua,pt1500-h10-2p5g\n");
	write_file(sysfs_dir, "factory_serial_number", "5948544312345678\n");
	pon_load_identity_defaults(sysfs_dir, board_path, "0.11.0", &def);
	assert(!strcmp(def.vendor_id, "YHTC"));
	assert(!strcmp(def.oam_model, "1500"));
	assert(!strcmp(def.equipment_id, "PT1500-H10"));
	assert(!strcmp(def.hardware_version, "PT1500R_V01"));
	assert(!strcmp(def.software_version, "V6.05.1001"));
	assert(def.omcc_version == 0xb0);

	/* 5b) PT1570-H10-CU board fallback matches stock CU firmware identity. */
	remove_file(sysfs_dir, "factory_serial_number");
	write_file(board_dir, "board_name", "youhua,pt1570-h10-cu-2p5g\n");
	pon_load_identity_defaults(sysfs_dir, board_path, "0.11.0", &def);
	assert(!strcmp(def.vendor_id, "YHTC"));
	assert(!strcmp(def.oam_model, "1570"));
	assert(!strcmp(def.equipment_id, "PT1570-H10-C"));
	assert(!strcmp(def.hardware_version, "V21.13.22"));
	assert(!strcmp(def.software_version, "3.04.15722U01"));
	assert(def.omcc_version == 0xb0);

	/* 6) Unknown board with empty factory falls back to safe non-zero ASCII defaults. */
	remove_file(sysfs_dir, "factory_serial_number");
	write_file(board_dir, "board_name", "vendor,unknown-board\n");
	pon_load_identity_defaults(sysfs_dir, board_path, "0.11.0", &def);
	assert(!strcmp(def.vendor_id, "OWRT"));
	assert(!strcmp(def.oam_model, "9617"));
	assert(!strcmp(def.equipment_id, "RTL9617C"));
	assert(!strcmp(def.hardware_version, "RTL9617C"));
	assert(!strcmp(def.software_version, "0.11.0"));
	assert(def.omcc_version == 0xb0);

	remove_file(board_dir, "board_name");
	rmdir(sysfs_dir);
	rmdir(board_dir);
	puts("PASS: factory > board-default > generic PON identity resolution and OMCC parser");
	return 0;
}
