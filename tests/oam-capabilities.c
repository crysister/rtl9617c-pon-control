// SPDX-License-Identifier: GPL-2.0-or-later
/* CTC capabilities and per-port mapping regression tests. */
#include <assert.h>
#include <errno.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "pon-backend.h"
#include "pon-oam.h"

bool pon_oam_debug;

static unsigned int mock_ports;
static bool mock_force_enodev;
static char mock_last_interface[IFNAMSIZ];

unsigned int __real_if_nametoindex(const char *name);
int __real_ioctl(int fd, unsigned long operation, ...);

unsigned int __wrap_if_nametoindex(const char *name)
{
	unsigned int port;

	if (!mock_ports)
		return __real_if_nametoindex(name);
	if (sscanf(name, "lan%u", &port) == 1 && port >= 1 && port <= PON_BACKEND_VLAN_PORTS)
		return port <= mock_ports ? port : 0;
	return 0;
}

int __wrap_ioctl(int fd, unsigned long operation, ...)
{
	struct ifreq *request;
	va_list arguments;
	unsigned int port;

	va_start(arguments, operation);
	request = va_arg(arguments, struct ifreq *);
	va_end(arguments);
	if (!mock_ports || (operation != SIOCETHTOOL && operation != SIOCGIFFLAGS))
		return __real_ioctl(fd, operation, request);

	snprintf(mock_last_interface, sizeof(mock_last_interface), "%s", request->ifr_name);
	if (sscanf(request->ifr_name, "lan%u", &port) != 1 || port < 1 ||
	    port > mock_ports || mock_force_enodev) {
		errno = ENODEV;
		return -1;
	}
	if (operation == SIOCGIFFLAGS) {
		request->ifr_flags = IFF_UP | IFF_RUNNING;
		return 0;
	}
	{
		struct ethtool_cmd *settings = (void *)request->ifr_data;

		assert(settings->cmd == ETHTOOL_GSET);
		settings->supported = SUPPORTED_1000baseT_Full;
	}
	return 0;
}

static void check_capabilities3(const char *dir, uint8_t expected_byte2)
{
	static const uint8_t get_cap3[] = {0x11, 0x11, 0x11, 1, 0xc7, 0x00, 0x0c, 0x00};
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_oam_session session = {};
	struct pon_backend backend = {};
	uint8_t input[PON_OAM_FRAME_MAX] = {}, output[PON_OAM_FRAME_MAX] = {};
	int len;

	if (dir)
		snprintf(backend.device, sizeof(backend.device), "%s", dir);
	pon_backend_bind(&identity, &backend);
	pon_oam_reset(&session);

	memcpy(input, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(input + 6, "\x00\x13\x25\0\0\0", 6);
	input[12] = 0x88;
	input[13] = 9;
	input[14] = 3;
	input[16] = 0x50;
	input[17] = 0xfe;
	memcpy(input + 18, get_cap3, sizeof(get_cap3));

	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	/* 18..20 OUI, 21 opcode=2 (GET response), 22..24 c7 00 0c, 25 width=3, 26..28 value */
	assert(output[21] == 2);
	assert(output[22] == 0xc7 && output[23] == 0x00 && output[24] == 0x0c);
	assert(output[25] == 3);
	assert(output[26] == 1);
	assert(output[27] == 0);
	assert(output[28] == expected_byte2);
	assert(output[29] == 0);
}

static void init_ctc_frame(uint8_t *input, const uint8_t *payload, size_t payload_len)
{
	memset(input, 0, PON_OAM_FRAME_MAX);
	memcpy(input, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(input + 6, "\x00\x13\x25\0\0\0", 6);
	input[12] = 0x88;
	input[13] = 9;
	input[14] = 3;
	input[16] = 0x50;
	input[17] = 0xfe;
	memcpy(input + 18, payload, payload_len);
}

static void check_port_vlan_get_set(void)
{
	/* CTC 2.1 (0x36/0x0001) GET port 1 VLAN (0xC7/0x0021). */
	static const uint8_t get_p1_v21[] = {
		0x11, 0x11, 0x11, 1,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x00
	};
	/* CTC 3.0 (0x37/0x0001) GET port 2 VLAN (0xC7/0x0021). */
	static const uint8_t get_p2_v30[] = {
		0x11, 0x11, 0x11, 1,
		0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x02,
		0xc7, 0x00, 0x21, 0x00
	};
	/* GET 0xC7/0x0021 without port object -> 0x86 Bad Parameters. */
	static const uint8_t get_no_obj[] = {
		0x11, 0x11, 0x11, 1,
		0xc7, 0x00, 0x21, 0x00
	};
	/* SET port 1 VLAN tag mode (0x01) + TCI 81 00 00 29 (VLAN 41). */
	static const uint8_t set_p1_tag[] = {
		0x11, 0x11, 0x11, 3,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 0x29, 0x00
	};
	/* SET invalid mode 0x05 -> 0x86 Bad Parameters. */
	static const uint8_t set_p1_bad[] = {
		0x11, 0x11, 0x11, 3,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x21, 0x01, 0x05, 0x00
	};
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_oam_session session = {};
	struct pon_backend backend = {};
	uint8_t input[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	int len;

	pon_backend_bind(&identity, &backend);
	pon_oam_reset(&session);

	/* Default GET returns 1-byte transparent mode (0x00). */
	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x01\x00\x00", 11));

	/* CTC 3.0 8-byte port object also returns 0x00. */
	init_ctc_frame(input, get_p2_v30, sizeof(get_p2_v30));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(output[21] == 2);
	assert(!memcmp(output + 22, "\x37\x00\x01\x04\x01\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));

	/* Missing port object returns 0x86 Bad Parameters. */
	init_ctc_frame(input, get_no_obj, sizeof(get_no_obj));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60);
	assert(!memcmp(output + 22, "\xc7\x00\x21\x86\x00", 5));

	/* Invalid mode on SET returns 0x86. */
	init_ctc_frame(input, set_p1_bad, sizeof(set_p1_bad));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 4);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x86\x00", 10));

	/* Valid SET caches rule for port 1 read-back while port 2 stays transparent. */
	init_ctc_frame(input, set_p1_tag, sizeof(set_p1_tag));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 4);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x80\x00", 10));

	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x05\x01\x81\x00\x00\x29\x00", 15));

	init_ctc_frame(input, get_p2_v30, sizeof(get_p2_v30));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x37\x00\x01\x04\x01\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));

	/* Advancing MPCP epoch resets cached VLAN rules back to transparent mode. */
	backend.epoch = 1;
	init_ctc_frame(input, get_p1_v21, sizeof(get_p1_v21));
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len == 60 && output[21] == 2);
	assert(!memcmp(output + 22, "\x36\x00\x01\x01\x01\xc7\x00\x21\x01\x00\x00", 11));

	/* 0x37 port object with leading 0x00000002 (PonWRT/ZTE style) is also accepted. */
	{
		static const uint8_t get_p2_zero_type[] = {
			0x11, 0x11, 0x11, 1,
			0x37, 0x00, 0x01, 0x04, 0x00, 0x00, 0x00, 0x02,
			0xc7, 0x00, 0x21, 0x00
		};

		init_ctc_frame(input, get_p2_zero_type, sizeof(get_p2_zero_type));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 2);
		assert(!memcmp(output + 22, "\x37\x00\x01\x04\x00\x00\x00\x02\xc7\x00\x21\x01\x00\x00", 14));
	}

	/* Carrier/vendor extended SET 0xC7/0x8024 (size=3) is acknowledged with 0x80. */
	{
		static const uint8_t set_c7_8024[] = {
			0x11, 0x11, 0x11, 3,
			0xc7, 0x80, 0x24, 0x03, 0x11, 0x22, 0x33, 0x00
		};

		init_ctc_frame(input, set_c7_8024, sizeof(set_c7_8024));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\xc7\x80\x24\x80\x00", 5));
	}

	/* Unimplemented CTC SET leaves return fake SETOK (0x80), matching stock
	 * Realtek eponoamd, while invalid parameters on implemented leaves still
	 * return 0x86 and non-CTC branches return 0x87. */
	{
		static const uint8_t set_unknown_ctc[] = {
			0x11, 0x11, 0x11, 3,
			0xc7, 0x12, 0x34, 0x02, 0xaa, 0xbb, 0x00
		};
		static const uint8_t set_bad_fec[] = {
			0x11, 0x11, 0x11, 3,
			0x07, 0x01, 0x3a, 0x04, 0x00, 0x00, 0x00, 0x09, 0x00
		};
		static const uint8_t set_bad_fastleave[] = {
			0x11, 0x11, 0x11, 3,
			0xc9, 0x00, 0x48, 0x01, 0x01, 0x00
		};
		static const uint8_t set_non_ctc_branch[] = {
			0x11, 0x11, 0x11, 3,
			0x55, 0x00, 0x01, 0x01, 0x01, 0x00
		};

		init_ctc_frame(input, set_unknown_ctc, sizeof(set_unknown_ctc));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\xc7\x12\x34\x80\x00", 5));

		init_ctc_frame(input, set_bad_fec, sizeof(set_bad_fec));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\x07\x01\x3a\x86\x00", 5));

		init_ctc_frame(input, set_bad_fastleave, sizeof(set_bad_fastleave));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\xc9\x00\x48\x86\x00", 5));

		init_ctc_frame(input, set_non_ctc_branch, sizeof(set_non_ctc_branch));
		len = pon_oam_receive(&session, &identity, input, 60, output);
		assert(len == 60 && output[21] == 4);
		assert(!memcmp(output + 22, "\x55\x00\x01\x87\x00", 5));
	}
}

static void check_deregister_backend(void)
{
	char tmpl[] = "/tmp/pon-dereg-XXXXXX";
	char *dir = mkdtemp(tmpl);
	char path[544];
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_backend backend = { .llid = 3, .epoch = UINT64_C(0x0102030405060708) };
	uint8_t raw[9] = {};
	FILE *f;

	assert(dir != NULL);
	snprintf(backend.device, sizeof(backend.device), "%s", dir);
	pon_backend_bind(&identity, &backend);
	assert(identity.deregister_llid != NULL);

	/* Missing sysfs node (older kernel) returns -ENOENT. */
	assert(identity.deregister_llid(identity.backend_context) == -ENOENT);

	/* Existing node receives 9-byte (llid, be64(epoch)) payload. */
	snprintf(path, sizeof(path), "%s/epon_deregister", dir);
	f = fopen(path, "wb");
	assert(f != NULL);
	fclose(f);
	assert(identity.deregister_llid(identity.backend_context) == 0);
	f = fopen(path, "rb");
	assert(f != NULL);
	assert(fread(raw, 1, sizeof(raw), f) == sizeof(raw));
	fclose(f);
	assert(!memcmp(raw, "\x03\x01\x02\x03\x04\x05\x06\x07\x08", sizeof(raw)));

	unlink(path);
	rmdir(dir);
}

static int send_ctc_get(const uint8_t *payload, size_t payload_size, uint8_t *output)
{
	struct pon_oam_identity identity = { .mac = {2, 1, 2, 3, 4, 5} };
	struct pon_oam_session session = {};
	struct pon_backend backend = {};
	uint8_t input[PON_OAM_FRAME_MAX];
	int len;

	pon_backend_bind(&identity, &backend);
	pon_oam_reset(&session);
	init_ctc_frame(input, payload, payload_size);
	len = pon_oam_receive(&session, &identity, input, 60, output);
	assert(len >= 60);
	assert(output[21] == 2);
	return len;
}

static void check_port_mapping(unsigned int ports)
{
	uint8_t payload[] = {
		0x11, 0x11, 0x11, 1,
		0x36, 0x00, 0x01, 0x01, 0x01,
		0xc7, 0x00, 0x11, 0x00
	};
	uint8_t output[PON_OAM_FRAME_MAX];
	char expected[IFNAMSIZ];
	unsigned int port;

	mock_ports = ports;
	for (port = 1; port <= ports; port++) {
		payload[8] = port;
		mock_last_interface[0] = 0;
		assert(send_ctc_get(payload, sizeof(payload), output) == 60);
		assert(!memcmp(output + 22, "\x36\x00\x01\x01", 4));
		assert(output[26] == port);
		assert(!memcmp(output + 27, "\xc7\x00\x11\x01\x01\x00", 6));
		snprintf(expected, sizeof(expected), "lan%u", ports - port + 1);
		assert(!strcmp(mock_last_interface, expected));
	}
	for (port = ports + 1; port <= PON_BACKEND_VLAN_PORTS; port++) {
		payload[8] = port;
		mock_last_interface[0] = 0;
		assert(send_ctc_get(payload, sizeof(payload), output) == 60);
		assert(!memcmp(output + 27, "\xc7\x00\x11\x87\x00", 5));
		assert(!mock_last_interface[0]);
	}
}

static void check_port_capabilities(unsigned int ports)
{
	uint8_t payload[] = {0x11, 0x11, 0x11, 1, 0xc7, 0x00, 0x04, 0x00};
	uint8_t output[PON_OAM_FRAME_MAX];
	uint64_t expected_mask = (UINT64_C(1) << ports) - 1, mask = 0;
	unsigned int byte;

	mock_ports = ports;
	mock_force_enodev = false;
	assert(send_ctc_get(payload, sizeof(payload), output) == 60);
	assert(!memcmp(output + 22, "\xc7\x00\x04\x1a", 4));
	assert(output[26] == 1);
	assert(output[27] == ports);
	for (byte = 0; byte < 8; byte++)
		mask = mask << 8 | output[28 + byte];
	assert(mask == expected_mask);
	assert(output[36] == 0);
	assert(output[47] == 8 && output[48] == 8);
	assert(output[49] == 8 && output[50] == 8);

	payload[6] = 0x07;
	assert(send_ctc_get(payload, sizeof(payload), output) == 67);
	assert(!memcmp(output + 22, "\xc7\x00\x07\x28", 4));
	assert(output[40] == ports);
	assert(output[46] == 0);
}

static void check_unavailable_ports(void)
{
	static const uint8_t payload[] = {0x11, 0x11, 0x11, 1, 0xc7, 0x00, 0x04, 0x00};
	uint8_t output[PON_OAM_FRAME_MAX];

	mock_ports = 2;
	mock_force_enodev = true;
	assert(send_ctc_get(payload, sizeof(payload), output) == 60);
	assert(!memcmp(output + 22, "\xc7\x00\x04\x87\x00", 5));
	mock_force_enodev = false;
	mock_ports = 0;
}

int main(void)
{
	char tmpl[] = "/tmp/pon-cap3-XXXXXX";
	char *dir = mkdtemp(tmpl);
	char path[544];
	FILE *f;

	assert(dir != NULL);

	/* Missing llid_count falls back safely to 1. */
	check_capabilities3(dir, 1);
	check_capabilities3(NULL, 1);

	/* Single-LLID device reports {1, 0, 1} (matches stock eponoamd & PonWRT). */
	snprintf(path, sizeof(path), "%s/llid_count", dir);
	f = fopen(path, "w");
	assert(f != NULL);
	fputs("1\n", f);
	fclose(f);
	check_capabilities3(dir, 1);

	/* Multi-LLID device reports actual llid_count. */
	f = fopen(path, "w");
	assert(f != NULL);
	fputs("4\n", f);
	fclose(f);
	check_capabilities3(dir, 4);

	unlink(path);
	rmdir(dir);
	check_port_vlan_get_set();
	check_deregister_backend();
	check_port_mapping(4);
	check_port_capabilities(4);
	check_port_mapping(2);
	check_port_capabilities(2);
	check_unavailable_ports();
	puts("PASS: two/four-port CTC capabilities, port mapping and VLAN GET/SET");
	return 0;
}
