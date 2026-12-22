/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RTL9617C_PON_DEFAULTS_H
#define RTL9617C_PON_DEFAULTS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PON_DEFAULT_SYSFS_DIR "/sys/bus/platform/devices/4f5500000.pon"
#define PON_DEFAULT_BOARD_PATH "/tmp/sysinfo/board_name"

struct pon_identity_defaults {
	char vendor_id[17];
	char oam_model[17];
	char equipment_id[33];
	char hardware_version[33];
	char software_version[33];
	uint8_t omcc_version;
};

/* Parse a standard ITU-T G.988 OMCC version (0x80..0xb4, hex "0xXX" or decimal). */
bool pon_parse_omcc_version(const char *text, uint8_t *out);

/* Parse a 32-hex-character (16-byte) OMCI Enhanced Security PSK; zeros out on failure. */
bool pon_parse_omci_psk(const char *text, uint8_t out[16]);

/* Extract a 4-byte ASCII vendor ID from a 12-char ASCII+hex or 16-char hex PON SN. */
bool pon_vendor_from_serial(const char *serial, char out[5]);

/* Resolve factory > board-default > generic-fallback PON identity fields. */
void pon_load_identity_defaults(const char *sysfs_dir, const char *board_path,
				const char *firmware_version,
				struct pon_identity_defaults *out);

#endif
