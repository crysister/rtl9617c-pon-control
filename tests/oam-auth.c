// SPDX-License-Identifier: GPL-2.0-or-later
/* CTC auth regression fixture.
 *
 * These cases encode the OEM observations at eponoamd FUN_00419338 and
 * FUN_00419c5c: bounded SET attributes advance the implicit progress path
 * before callback lookup; selectors/GET do not; an explicit type-5 result
 * disables progress; challenge is activity, not a result state.
 */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "pon-oam.h"

bool pon_oam_debug;
static const struct pon_oam_identity identity = { .mac = { 2, 1, 2, 3, 4, 5 } };

static void frame(uint8_t *data, unsigned int type)
{
	memset(data, 0, PON_OAM_FRAME_MAX);
	memcpy(data, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(data + 6, "\x00\x13\x25\0\0\0", 6);
	data[12] = 0x88;
	data[13] = 9;
	data[14] = 3;
	data[16] = 0x50;
	data[17] = 0xfe;
	memcpy(data + 18, "\x11\x11\x11", 3);
	data[21] = (uint8_t)type;
}

static int receive(struct pon_oam_session *session, const uint8_t *data, size_t length)
{
	uint8_t output[PON_OAM_FRAME_MAX];

	return pon_oam_receive(session, &identity, data, length, output);
}

static void reset_session(struct pon_oam_session *session)
{
	memset(session, 0, sizeof(*session));
	pon_oam_reset(session);
}

static size_t attribute(uint8_t *data, size_t position, unsigned int branch,
			unsigned int leaf)
{
	data[position++] = (uint8_t)branch;
	data[position++] = (uint8_t)(leaf >> 8);
	data[position++] = (uint8_t)leaf;
	data[position++] = 1;
	data[position++] = 0x42;
	return position;
}

static void send_one_set(struct pon_oam_session *session, unsigned int branch)
{
	uint8_t data[PON_OAM_FRAME_MAX];
	size_t length;

	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, branch, 0x1234);
	assert(receive(session, data, length) > PON_OAM_HANDLED);
}

static int send_result(struct pon_oam_session *session, unsigned int code,
			unsigned int declared, unsigned int available)
{
	uint8_t data[PON_OAM_FRAME_MAX];
	uint8_t output[PON_OAM_FRAME_MAX];

	assert(available <= PON_OAM_FRAME_MAX - 25);
	frame(data, PON_OAM_CTC_TYPE_AUTH);
	data[22] = (uint8_t)code;
	data[23] = (uint8_t)(declared >> 8);
	data[24] = (uint8_t)declared;
	memset(data + 25, 2, available);
	return pon_oam_receive(session, &identity, data, 25 + available, output);
}

static int send_challenge(struct pon_oam_session *session, unsigned int length)
{
	uint8_t data[PON_OAM_FRAME_MAX];
	uint8_t output[PON_OAM_FRAME_MAX];

	frame(data, PON_OAM_CTC_TYPE_AUTH);
	data[22] = PON_OAM_CTC_AUTH_CHALLENGE;
	data[23] = 0;
	data[24] = 1;
	data[25] = PON_OAM_CTC_AUTH_TYPE_LOID;
	return pon_oam_receive(session, &identity, data, length, output);
}

static void test_three_set_progress(void)
{
	struct pon_oam_session session;
	uint8_t data[PON_OAM_FRAME_MAX];
	size_t length;

	reset_session(&session);
	assert(session.auth_source == PON_AUTH_SOURCE_NONE);
	send_one_set(&session, 7);
	assert(session.auth_set_attributes == 1);
	assert(!session.auth_succeeded);
	send_one_set(&session, 9);
	assert(session.auth_set_attributes == 2);
	assert(!session.auth_succeeded);
	send_one_set(&session, 0xc7);
	assert(session.auth_set_attributes == 3);
	assert(session.auth == PON_AUTH_ACCEPTED);
	assert(session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	assert(!session.auth_result_seen);
	assert(session.auth_results == 0);
	assert(session.auth_successes == 1);

	/* The count is attributes, not SET PDU count. */
	reset_session(&session);
	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, 7, 0x1234);
	length = attribute(data, length, 9, 0x1234);
	length = attribute(data, length, 0xc9, 0x1234);
	assert(receive(&session, data, length) > PON_OAM_HANDLED);
	assert(session.auth_set_attributes == 3);
	assert(session.auth_succeeded);
	assert(session.auth_successes == 1);

	/* A fourth qualifying attribute is saturated, not a second success. */
	send_one_set(&session, 7);
	assert(session.auth_set_attributes == 3);
	assert(session.auth_successes == 1);
}

static uint8_t failing_set(void *context, const struct pon_oam_request *request,
			const uint8_t *value, size_t size)
{
	unsigned int *calls = context;

	assert(request->branch == 0xc7);
	assert(size == 1 && value[0] == 0x42);
	(*calls)++;
	return 0x87;
}

static void test_progress_does_not_require_backend_success(void)
{
	struct pon_oam_session session;
	struct pon_oam_identity backend_identity = identity;
	uint8_t data[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	unsigned int calls = 0;
	size_t length;

	reset_session(&session);
	backend_identity.backend_context = &calls;
	backend_identity.set_parameter = failing_set;
	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, 0xc7, 0x1234);
	length = attribute(data, length, 0xc7, 0x1235);
	length = attribute(data, length, 0xc7, 0x1236);
	assert(pon_oam_receive(&session, &backend_identity, data, length, output) > PON_OAM_HANDLED);
	assert(calls == 3);
	assert(session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	assert(session.auth_results == 0);
	assert(output[25] == 0x87 && output[29] == 0x87 && output[33] == 0x87);
}

static void test_selectors_get_and_bad_width_do_not_count(void)
{
	struct pon_oam_session session;
	uint8_t data[PON_OAM_FRAME_MAX];
	size_t length;

	reset_session(&session);
	frame(data, PON_OAM_CTC_TYPE_GET);
	memcpy(data + 22, "\xc7\0\x01", 3);
	assert(receive(&session, data, 25) > PON_OAM_HANDLED);
	assert(session.auth_set_attributes == 0);

	reset_session(&session);
	frame(data, PON_OAM_CTC_TYPE_SET);
	memcpy(data + 22, "\x36\0\x01\x01\x01\x37\0\x01\x04\x01\0\0\x01", 13);
	assert(receive(&session, data, 35) == PON_OAM_IGNORED);
	assert(session.auth_set_attributes == 0);

	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, 0x42, 1);
	(void)receive(&session, data, length);
	assert(session.auth_set_attributes == 0);

	/* Truncated qualifying attributes never advance progress. */
	send_one_set(&session, 7);
	send_one_set(&session, 9);
	frame(data, PON_OAM_CTC_TYPE_SET);
	memcpy(data + 22, "\xc7\x12\x34\x02\x42", 5);
	assert(receive(&session, data, 27) < 0);
	assert(session.auth_set_attributes == 2);
	assert(!session.auth_succeeded);
}

static void test_explicit_results_are_bounded_and_gate_progress(void)
{
	struct pon_oam_session session;
	unsigned int declared;

	for (declared = 0; declared <= 3; declared++) {
		reset_session(&session);
		assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, declared, declared + 4) == PON_OAM_HANDLED);
		assert(session.auth == PON_AUTH_ACCEPTED);
		assert(session.auth_succeeded);
		assert(session.auth_result_seen);
		assert(session.auth_source == PON_AUTH_SOURCE_CTC_RESULT);
		assert(session.auth_results == 1 && session.auth_successes == 1);
	}

	reset_session(&session);
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 2, 1) < 0);
	assert(!session.auth_result_seen && session.auth_results == 0);
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 0, 0) < 0);
	assert(!session.auth_result_seen && session.auth_results == 0);
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 2, 2) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_REJECTED && session.auth_failure == 2);
	assert(session.auth_result_seen);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_RESULT);

	/* Explicit result disables implicit three-SET progress. */
	send_one_set(&session, 7);
	send_one_set(&session, 9);
	send_one_set(&session, 0xc7);
	assert(session.auth == PON_AUTH_REJECTED);
	assert(!session.auth_succeeded);
	assert(session.auth_results == 1 && session.auth_successes == 0);

	/* Explicit success clears the old rejection reason. */
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 1, 1) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(session.auth_failure == 0);
	assert(session.auth_results == 2 && session.auth_successes == 1);
}

static void test_challenge_does_not_revoke_result(void)
{
	struct pon_oam_session session;

	reset_session(&session);
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	session.auth_success_boot_ms = 1000;
	session.auth_success_ms = 1794656000000ULL;
	assert(send_challenge(&session, 26) == 63);
	assert(session.auth == PON_AUTH_ACCEPTED);
	assert(session.auth_succeeded);
	assert(session.auth_success_boot_ms == 1000);
	assert(session.auth_success_ms == 1794656000000ULL);
	assert(session.auth_challenges == 1 && session.auth_results == 1);

	reset_session(&session);
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 1) == PON_OAM_HANDLED);
	assert(session.auth_failure == 2);
	assert(send_challenge(&session, 26) == 63);
	assert(session.auth == PON_AUTH_REJECTED);
	assert(!session.auth_succeeded && session.auth_failure == 2);
	assert(session.auth_results == 1 && session.auth_failures == 1);
}

static void test_duration_and_reset(void)
{
	struct pon_oam_session session;

	reset_session(&session);
	assert(pon_oam_auth_duration_ms(&session, 5000) == 0);
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	session.auth_success_boot_ms = 1000;
	session.auth_success_ms = 1794656000000ULL;
	assert(pon_oam_auth_duration_ms(&session, 4999) == 3999);
	/* Wall clock corrections do not alter duration. */
	session.auth_success_ms = 1;
	assert(pon_oam_auth_duration_ms(&session, 5000) == 4000);
	assert(pon_oam_auth_duration_ms(&session, 999) == 0);

	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 1) == PON_OAM_HANDLED);
	assert(!session.auth_succeeded);
	assert(session.auth_failure == 2 && session.last_auth_failure == 2 && session.last_auth_failure_ms > 0);
	assert(session.auth_success_ms == 0 && session.auth_success_boot_ms == 0);
	assert(pon_oam_auth_duration_ms(&session, 10000) == 0);
	pon_oam_reset(&session);
	assert(session.auth == PON_AUTH_WAITING);
	assert(session.auth_source == PON_AUTH_SOURCE_NONE);
	assert(!session.auth_result_seen && session.auth_set_attributes == 0);
	assert(!session.auth_succeeded && session.auth_failure == 0);
	/* Sticky rejection telemetry survives MPCP deregister/reset until auth succeeds. */
	assert(session.last_auth_failure == 2 && session.last_auth_failure_ms > 0);
	assert(session.auth_success_ms == 0 && session.auth_success_boot_ms == 0);
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	assert(session.last_auth_failure == 0 && session.last_auth_failure_ms == 0);
}

static void test_flags_regression_not_reintroduced(void)
{
	static const unsigned int peer_flags[] = {0, 8, 16, 32, 64, 0xffff};
	struct pon_oam_session session;
	uint8_t output[PON_OAM_FRAME_MAX];
	unsigned int present, index;

	for (present = 0; present < 2; present++) {
		for (index = 0; index < sizeof(peer_flags) / sizeof(peer_flags[0]); index++) {
			unsigned int expected = present ? 0x10 : 8;
			unsigned int actual;

			reset_session(&session);
			session.have_peer = present;
			session.peer_flags = peer_flags[index];
			pon_oam_information(&session, &identity, output);
			actual = ((unsigned int)output[15] << 8) | output[16];
			expected |= (peer_flags[index] & 16) ? 64 : (peer_flags[index] & 8) ? 32 : 0;
			assert(actual == expected && !(actual & 7));
			assert(!memcmp(output + 6, identity.mac, 6));
			assert(!memcmp(output + 27, identity.mac, 6));
		}
	}
}

static void test_loid_challenge_and_non_loid_nak(void)
{
	static const uint8_t expected_hdr[] = {0x11, 0x11, 0x11, 5, 2, 0, 37, 1};
	static const uint8_t expected_nak[] = {0x11, 0x11, 0x11, 5, 2, 0, 2, 2, 1};
	struct pon_oam_identity loid_id = {
		.mac = {2, 1, 2, 3, 4, 5},
		.loid_configured = true,
	};
	struct pon_oam_session session;
	uint8_t input[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	size_t i;

	/* Blank password is valid: 24-byte right-aligned LOID + 12 zero bytes. */
	memcpy(loid_id.loid, "0012345678", 10);
	reset_session(&session);
	frame(input, PON_OAM_CTC_TYPE_AUTH);
	input[22] = PON_OAM_CTC_AUTH_CHALLENGE;
	input[23] = 0;
	input[24] = 1;
	input[25] = PON_OAM_CTC_AUTH_TYPE_LOID;
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) == 63);
	assert(!memcmp(output + 18, expected_hdr, sizeof(expected_hdr)));
	for (i = 26; i < 40; i++)
		assert(output[i] == 0);
	assert(!memcmp(output + 40, "0012345678", 10));
	for (i = 50; i < 62; i++)
		assert(output[i] == 0);
	assert(output[62] == 0);
	assert(session.auth == PON_AUTH_CHALLENGE);

	/* Explicit password + implicit 0x0101 challenge form. */
	memcpy(loid_id.password, "secret", 6);
	input[23] = 1;
	input[24] = 1;
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) == 63);
	assert(!memcmp(output + 40, "0012345678", 10));
	for (i = 50; i < 56; i++)
		assert(output[i] == 0);
	assert(!memcmp(output + 56, "secret", 6));

	/* Unconfigured LOID (MAC-auth lines) answers with empty zero-padded fields, never default credentials. */
	reset_session(&session);
	input[23] = 0;
	input[24] = 1;
	input[25] = PON_OAM_CTC_AUTH_TYPE_LOID;
	assert(pon_oam_receive(&session, &identity, input, 60, output) == 63);
	for (i = PON_OAM_CTC_AUTH_LOID_OFFSET; i < PON_OAM_CTC_AUTH_REPLY_BYTES; i++)
		assert(output[i] == 0);

	/* Non-LOID challenge returns a 60-byte zero-padded NAK requesting LOID. */
	input[25] = 3;
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) == 60);
	assert(!memcmp(output + 18, expected_nak, sizeof(expected_nak)));
	for (i = 27; i < 60; i++)
		assert(output[i] == 0);

	/* Stock eponoamd accepts any bounded challenge body (>= 1 byte), including
	 * multi-byte LOID challenges and non-LOID challenges carrying a nonce. */
	input[23] = 0;
	input[24] = 2;
	input[25] = PON_OAM_CTC_AUTH_TYPE_LOID;
	input[26] = 0xaa;
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) == 63);
	assert(!memcmp(output + 40, "0012345678", 10));

	input[23] = 0;
	input[24] = 17;
	input[25] = 3;
	memset(input + 26, 0x55, 16);
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) == 60);
	assert(!memcmp(output + 18, expected_nak, sizeof(expected_nak)));

	/* Zero-length or truncated challenge is still rejected cleanly. */
	input[23] = 0;
	input[24] = 0;
	assert(pon_oam_receive(&session, &loid_id, input, 60, output) < 0);
	input[23] = 0;
	input[24] = 10;
	assert(pon_oam_receive(&session, &loid_id, input, 30, output) < 0);
}

static void test_post_auth_revision_and_vendor_tail_updates(void)
{
	struct pon_oam_session session;
	uint8_t local_info[PON_OAM_FRAME_MAX], peer[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	uint8_t peer_local[14] = {1, 0, 1, 0, 0x0f, 5, 0xee, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0};
	unsigned int generation;
	size_t len;

	reset_session(&session);
	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 60);
	pon_oam_information_sent(&session, local_info);

	/* Establish discovery with LOCAL_STABLE and Remote echo. */
	memset(peer, 0, sizeof(peer));
	memcpy(peer, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(peer + 6, "\x00\x13\x25\0\0\0", 6);
	peer[12] = 0x88;
	peer[13] = 9;
	peer[14] = 3;
	peer[15] = 0;
	peer[16] = 0x50;
	peer[17] = 0;
	peer[18] = 1;
	peer[19] = 16;
	memcpy(peer + 20, peer_local, sizeof(peer_local));
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.local_echoed && pon_oam_discovery_complete(&session));

	/* Accept LOID authentication. */
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	generation = session.generation;

	/* Live 10G-EPON OLT updates revision 1 -> 0 after auth while stable+echoed. */
	peer[21] = 0;
	peer[22] = 0;
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation);
	assert(session.local_echoed && session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);

	/* Vendor-specific tail update also keeps discovery and auth intact. */
	peer[30] ^= 0xff;
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation);
	assert(session.local_echoed && session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);

	/* Keepalive Information PDU omitting Remote TLV under LOCAL_STABLE
	 * preserves discovery and authentication state. */
	peer[34] = 0;
	peer[35] = 0;
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation);
	assert(session.local_echoed && pon_oam_discovery_complete(&session));
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);

	/* Restore Remote TLV, then verify mismatched Remote TLV resets session. */
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	peer[43] ^= 0xff;
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation + 1);
	assert(!session.local_echoed && session.auth == PON_AUTH_WAITING);

	/* Re-establish, then verify dropping LOCAL_STABLE while changing revision resets. */
	reset_session(&session);
	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 60);
	pon_oam_information_sent(&session, local_info);
	peer[16] = 0x50;
	peer[21] = 0;
	peer[22] = 1;
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	generation = session.generation;
	peer[16] = 0x08;
	peer[22] = 2;
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation + 1);
	assert(session.auth == PON_AUTH_WAITING && !session.auth_succeeded);
}

static void init_info_frame(uint8_t *peer, uint16_t flags, const uint8_t peer_local[14])
{
	memset(peer, 0, PON_OAM_FRAME_MAX);
	memcpy(peer, "\x01\x80\xc2\0\0\x02", 6);
	memcpy(peer + 6, "\x00\x13\x25\0\0\0", 6);
	peer[12] = 0x88;
	peer[13] = 9;
	peer[14] = 3;
	peer[15] = (uint8_t)(flags >> 8);
	peer[16] = (uint8_t)flags;
	peer[17] = 0;
	peer[18] = 1;
	peer[19] = 16;
	memcpy(peer + 20, peer_local, 14);
}

static void test_initial_eval_revision_and_ctc_extensions(void)
{
	struct pon_oam_session session;
	uint8_t local_info[PON_OAM_FRAME_MAX], peer[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	uint8_t peer_local[14] = {1, 0, 0, 2, 0x0f, 5, 0xee, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0};
	unsigned int generation;
	size_t len;

	/* 1) Initial LOCAL_EVAL discovery advancing revision + state + adding Remote TLV
	 *    must NOT reset have_sent or lose local_echoed. */
	reset_session(&session);
	generation = session.generation;
	init_info_frame(peer, 0x0008, peer_local);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation && session.have_peer && !session.local_echoed);

	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 60);
	pon_oam_information_sent(&session, local_info);

	peer_local[2] = 1; /* revision 0 -> 1 */
	peer_local[3] = 0; /* state 2 -> 0 */
	init_info_frame(peer, 0x0028, peer_local);
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.generation == generation);
	assert(session.have_sent && session.local_echoed);

	/* 2) Direct 7-byte CTC selection before local_echoed is accepted, answered once,
	 *    stays silent on plain keepalives, and re-answers if OLT sends fe 07 again. */
	reset_session(&session);
	init_info_frame(peer, 0x0008, peer_local);
	memcpy(peer + 34, "\xfe\x07\x11\x11\x11\x01\x30", 7);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(!session.local_echoed);
	assert(session.extension_selected && session.extension_negotiated);
	assert(session.extension_version == 0x30 && !session.extension_echo_answered);

	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 60);
	assert(!memcmp(local_info + 50, "\xfe\x07\x11\x11\x11\x01\x30", 7));
	pon_oam_information_sent(&session, local_info);
	assert(session.extension_echo_answered && session.extension_quiet);

	/* Plain keepalive without 0xFE keeps our periodic Information frame quiet. */
	len = pon_oam_information(&session, &identity, local_info);
	assert(len == 60 && local_info[50] == 0);

	/* OLT repeating fe 07 (e.g. lost echo or per-frame echo OLT) re-arms one echo. */
	init_info_frame(peer, 0x0050, peer_local);
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	memcpy(peer + 50, "\xfe\x07\x11\x11\x11\x01\x30", 7);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.extension_selected && !session.extension_echo_answered);
	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 60 && !memcmp(local_info + 50, "\xfe\x07\x11\x11\x11\x01\x30", 7));
	pon_oam_information_sent(&session, local_info);
	assert(session.extension_echo_answered && session.extension_quiet);

	/* 3) OLT capability list with only 0xc1..0xc5 is accepted and answered with table B. */
	reset_session(&session);
	init_info_frame(peer, 0x0008, peer_local);
	memcpy(peer + 34, "\xfe\x0f\x11\x11\x11\x01\x00\x11\x11\x11\xc1\x11\x11\x11\xc3", 15);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.extension_advertised && session.extension_version == 0xc3);
	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 99 && local_info[50] == 0xfe && local_info[51] == PON_OAM_CTC_EXT_TLV_EXT_LIST_BYTES);
	assert(local_info[50 + 7 + 7 * 4 + 3] == 0xc3);

	/* 4) Mixed list (standard 0x30 + 0xc1) prefers 0x30 and keeps stock 27-byte list. */
	reset_session(&session);
	init_info_frame(peer, 0x0008, peer_local);
	memcpy(peer + 34, "\xfe\x0f\x11\x11\x11\x01\x00\x11\x11\x11\x30\x11\x11\x11\xc1", 15);
	assert(pon_oam_receive(&session, &identity, peer, 60, output) == PON_OAM_HANDLED);
	assert(session.extension_advertised && session.extension_version == 0x30);
	len = pon_oam_information(&session, &identity, local_info);
	assert(len >= 79 && local_info[50] == 0xfe && local_info[51] == PON_OAM_CTC_EXT_TLV_LIST_BYTES);
}

static void establish_stable_discovery(struct pon_oam_session *session,
				       const struct pon_oam_identity *id)
{
	uint8_t local_info[PON_OAM_FRAME_MAX], peer[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	uint8_t peer_local[14] = {1, 0, 1, 0, 0x0f, 5, 0xee, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0};
	size_t len;

	len = pon_oam_information(session, id, local_info);
	assert(len >= 60);
	pon_oam_information_sent(session, local_info);
	init_info_frame(peer, 0x0050, peer_local);
	peer[34] = 2;
	peer[35] = 16;
	memcpy(peer + 36, local_info + 20, 14);
	assert(pon_oam_receive(session, id, peer, 60, output) == PON_OAM_HANDLED);
	assert(pon_oam_discovery_complete(session));
	assert(session->discovery_stable_boot_ms > 0);
}

static void test_mac_discovery_grace_and_loid_guards(void)
{
	struct pon_oam_identity loid_id = {
		.mac = {2, 1, 2, 3, 4, 5},
		.loid = "user123",
		.loid_configured = true,
	};
	struct pon_oam_session session;
	uint8_t data[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	uint64_t t0;
	size_t length;

	/* 1) MAC-mode discovery waits out the 5 s settle window before accepting. */
	reset_session(&session);
	establish_stable_discovery(&session, &identity);
	t0 = session.discovery_stable_boot_ms;
	assert(session.auth == PON_AUTH_WAITING && !session.auth_succeeded);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "none"));
	assert(!pon_oam_poll_mac_auth(&session, &identity, t0 + PON_OAM_MAC_AUTH_SETTLE_MS - 1));
	assert(session.auth == PON_AUTH_WAITING && session.auth_successes == 0);

	/* Single CTC SET (e.g. c7/8024) during grace window stays waiting. */
	send_one_set(&session, 0xc7);
	assert(session.auth_set_attributes == 1 && session.auth == PON_AUTH_WAITING);

	/* At t0 + 5000 ms, MAC discovery fallback accepts exactly once as MAC mode. */
	assert(pon_oam_poll_mac_auth(&session, &identity, t0 + PON_OAM_MAC_AUTH_SETTLE_MS));
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_MAC_DISCOVERY);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "mac"));
	assert(session.auth_successes == 1);
	assert(!pon_oam_poll_mac_auth(&session, &identity, t0 + PON_OAM_MAC_AUTH_SETTLE_MS + 1000));
	assert(session.auth_successes == 1);

	/* 2) Late type-5 challenge after quiet MAC_DISCOVERY (still < 3 SETs)
	 *    revokes provisional MAC_DISCOVERY and rolls back auth_successes. */
	assert(send_challenge(&session, 26) == 63);
	assert(session.auth == PON_AUTH_CHALLENGE);
	assert(!session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_NONE);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "loid"));
	assert(session.auth_successes == 0);
	assert(!pon_oam_poll_mac_auth(&session, &identity, t0 + 60000));

	/* 3) Live MAC-auth OLT order A: OLT sends 3 probing 05 01 challenges with
	 *    no 05 03/05 04 result, then pushes >= 3 CTC SET attributes (stock
	 *    eponoamd 0x418728 accepts as MAC mode / CTC_SET_PROGRESS). */
	reset_session(&session);
	establish_stable_discovery(&session, &identity);
	assert(send_challenge(&session, 26) == 63);
	assert(send_challenge(&session, 26) == 63);
	assert(send_challenge(&session, 26) == 63);
	assert(session.auth_challenges == 3 && !session.auth_result_seen);
	assert(session.auth == PON_AUTH_CHALLENGE);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "loid"));
	send_one_set(&session, 7);
	send_one_set(&session, 9);
	assert(session.auth == PON_AUTH_CHALLENGE && !session.auth_succeeded);
	send_one_set(&session, 0xc7);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "mac"));
	assert(session.auth_successes == 1);

	/* 4) Live MAC-auth OLT order B: OLT sends >= 3 CTC SET attributes BEFORE
	 *    sending probing 05 01 challenges (no 05 03/05 04).  Stock eponoamd
	 *    0x418d60 replies to 05 01 without revoking CTC_SET_PROGRESS. */
	assert(send_challenge(&session, 26) == 63);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "mac"));
	assert(session.auth_successes == 1);

	/* Completing 3 CTC SETs after MAC_DISCOVERY upgrades source without double-counting. */
	reset_session(&session);
	establish_stable_discovery(&session, &identity);
	t0 = session.discovery_stable_boot_ms;
	assert(pon_oam_poll_mac_auth(&session, &identity, t0 + PON_OAM_MAC_AUTH_SETTLE_MS));
	assert(session.auth_source == PON_AUTH_SOURCE_MAC_DISCOVERY && session.auth_successes == 1);
	send_one_set(&session, 7);
	send_one_set(&session, 9);
	send_one_set(&session, 0xc7);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS && session.auth_successes == 1);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "mac"));

	/* 5) Late type-5 accept after provisional MAC discovery or 3-SET upgrades
	 *    to CTC_RESULT / LOID mode without double-counting auth_successes. */
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_result_seen);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_RESULT);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "loid"));
	assert(session.auth_successes == 1);

	/* 6) Explicit reject overrides provisional MAC/3-SET accept, rolls back
	 *    auth_successes, and blocks all subsequent MAC fallback / 3-SET paths. */
	reset_session(&session);
	establish_stable_discovery(&session, &identity);
	t0 = session.discovery_stable_boot_ms;
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 1) == PON_OAM_HANDLED);
	assert(!pon_oam_poll_mac_auth(&session, &identity, t0 + 60000));
	send_one_set(&session, 7);
	send_one_set(&session, 9);
	send_one_set(&session, 0xc7);
	assert(session.auth == PON_AUTH_REJECTED && !session.auth_succeeded);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "loid"));

	reset_session(&session);
	establish_stable_discovery(&session, &identity);
	t0 = session.discovery_stable_boot_ms;
	assert(pon_oam_poll_mac_auth(&session, &identity, t0 + PON_OAM_MAC_AUTH_SETTLE_MS));
	assert(session.auth_successes == 1);
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 2) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_REJECTED && !session.auth_succeeded);
	assert(!strcmp(pon_oam_auth_mode(&session, false), "loid"));
	assert(session.auth_successes == 0 && session.auth_failures == 1);

	/* 7) Configured LOID disables quiet 5 s MAC discovery fallback (shows LOID
	 *    waiting), while active 3-SET provisioning without a type-5 verdict
	 *    still matches stock eponoamd MAC mode until an explicit type-5 result. */
	reset_session(&session);
	establish_stable_discovery(&session, &loid_id);
	t0 = session.discovery_stable_boot_ms;
	assert(!pon_oam_poll_mac_auth(&session, &loid_id, t0 + 60000));
	assert(session.auth == PON_AUTH_WAITING && !session.auth_succeeded);
	assert(!strcmp(pon_oam_auth_mode(&session, true), "loid"));
	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, 7, 0x1234);
	length = attribute(data, length, 9, 0x1234);
	length = attribute(data, length, 0xc7, 0x1234);
	assert(pon_oam_receive(&session, &loid_id, data, length, output) > PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(session.auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	assert(!strcmp(pon_oam_auth_mode(&session, true), "mac"));
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 1) == PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_REJECTED && session.auth_successes == 0);
	assert(!strcmp(pon_oam_auth_mode(&session, true), "loid"));
}

static void test_onu_sn_versions_and_ctc_dba(void)
{
	static const uint8_t ver_38[] = {0x01, 0x13, 0x20, 0x21, 0xc1, 0xc2, 0xc3};
	static const uint8_t ver_54[] = {0x30, 0xc4, 0xc5};
	struct pon_oam_identity eq_id = {
		.mac = {2, 1, 2, 3, 4, 5},
		.vendor = {'Y', 'H', 'T', 'C'},
		.model = {'1', '5', '7', '0'},
		.equipment = "PT1570-H10-C",
		.hardware = "V21.13.22",
		.software = "3.04.15722U01",
	};
	struct pon_oam_session session;
	uint8_t input[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	size_t i;

	/* 1) ONU SN (0xC7/0x0001) returns 38B for <=0x21 / 0xc1..0xc3 and 54B for 0x30 / 0xc4 / 0xc5. */
	for (i = 0; i < sizeof(ver_38); i++) {
		reset_session(&session);
		session.extension_version = ver_38[i];
		frame(input, PON_OAM_CTC_TYPE_GET);
		memcpy(input + 22, "\xc7\x00\x01\x00", 4);
		assert(pon_oam_receive(&session, &eq_id, input, 60, output) == 65);
		assert(output[21] == 2 && output[22] == 0xc7 && output[24] == 1);
		assert(output[25] == 38 && output[64] == 0);
	}
	for (i = 0; i < sizeof(ver_54); i++) {
		reset_session(&session);
		session.extension_version = ver_54[i];
		frame(input, PON_OAM_CTC_TYPE_GET);
		memcpy(input + 22, "\xc7\x00\x01\x00", 4);
		assert(pon_oam_receive(&session, &eq_id, input, 60, output) == 81);
		assert(output[21] == 2 && output[22] == 0xc7 && output[24] == 1);
		assert(output[25] == 54 && output[80] == 0);
		/* Right-aligned 16-byte Equipment ID at onu[38..53] -> output[64..79]. */
		assert(!memcmp(output + 26 + 38, "\0\0\0\0PT1570-H10-C", 16));
	}

	/* 2) CTC opcode 0x0A (DBA queue-set thresholds GET & SET). */
	reset_session(&session);
	frame(input, PON_OAM_CTC_TYPE_DBA);
	input[22] = PON_OAM_CTC_DBA_GET_REQ;
	assert(pon_oam_receive(&session, &eq_id, input, 60, output) == 60);
	assert(output[21] == PON_OAM_CTC_TYPE_DBA);
	assert(output[22] == PON_OAM_CTC_DBA_GET_RESP);
	assert(output[23] == 2 && output[24] == 0xff);
	for (i = 25; i < 41; i++)
		assert(output[i] == 0xff);

	/* SET with 3 queue sets (2 threshold sets: bitmap 0x05 -> q0,q2; bitmap 0x80 -> q7). */
	frame(input, PON_OAM_CTC_TYPE_DBA);
	input[22] = PON_OAM_CTC_DBA_SET_REQ;
	input[23] = 3;
	input[24] = 0x05;
	input[25] = 0x01; input[26] = 0x00; /* q0 = 0x0100 */
	input[27] = 0x04; input[28] = 0x00; /* q2 = 0x0400 */
	input[29] = 0x80;
	input[30] = 0x10; input[31] = 0x00; /* q7 = 0x1000 */
	assert(pon_oam_receive(&session, &eq_id, input, 60, output) == 60);
	assert(output[21] == PON_OAM_CTC_TYPE_DBA);
	assert(output[22] == PON_OAM_CTC_DBA_SET_RESP);
	assert(output[23] == 1); /* Set ACK */
	assert(!memcmp(output + 24, "\x03\x05\x01\x00\x04\x00\x80\x10\x00", 9));
	assert(session.provisioning_seen);

	/* Subsequent GET reads back the stored DBA thresholds. */
	frame(input, PON_OAM_CTC_TYPE_DBA);
	input[22] = PON_OAM_CTC_DBA_GET_REQ;
	assert(pon_oam_receive(&session, &eq_id, input, 60, output) == 60);
	assert(output[22] == PON_OAM_CTC_DBA_GET_RESP);
	assert(!memcmp(output + 23, "\x03\x05\x01\x00\x04\x00\x80\x10\x00", 9));

	/* Invalid queue-set count or truncated payload fails without mutating state. */
	frame(input, PON_OAM_CTC_TYPE_DBA);
	input[22] = PON_OAM_CTC_DBA_SET_REQ;
	input[23] = 1;
	assert(pon_oam_receive(&session, &eq_id, input, 60, output) < 0);
	input[23] = 2;
	input[24] = 0xff;
	assert(pon_oam_receive(&session, &eq_id, input, 30, output) < 0);
	assert(session.dba_sets == 2 && session.dba_report[0] == 0x05);
}

struct mock_deregister_ctx {
	unsigned int calls;
	int next_result;
};

static int mock_deregister_llid(void *context)
{
	struct mock_deregister_ctx *ctx = context;

	ctx->calls++;
	return ctx->next_result;
}

static void test_loid_auth_stall_recovery(void)
{
	struct mock_deregister_ctx ctx = {};
	struct pon_oam_identity mac_id = {
		.mac = {2, 1, 2, 3, 4, 5},
		.loid_configured = false,
		.backend_context = &ctx,
		.deregister_llid = mock_deregister_llid,
	};
	struct pon_oam_identity loid_id = {
		.mac = {2, 1, 2, 3, 4, 5},
		.loid = "user123",
		.password = "pass",
		.loid_configured = true,
		.backend_context = &ctx,
		.deregister_llid = mock_deregister_llid,
	};
	struct pon_oam_session session;
	uint8_t data[PON_OAM_FRAME_MAX], output[PON_OAM_FRAME_MAX];
	uint64_t t0;
	size_t length;

	/* 1) Pure MAC-auth line (no LOID configured): probing 05 01 never triggers deregister. */
	reset_session(&session);
	establish_stable_discovery(&session, &mac_id);
	frame(data, PON_OAM_CTC_TYPE_AUTH);
	data[22] = PON_OAM_CTC_AUTH_CHALLENGE;
	data[23] = 0; data[24] = 1; data[25] = 1;
	assert(pon_oam_receive(&session, &mac_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(t0 > 0);
	assert(pon_oam_poll_loid_recovery(&session, &mac_id, t0 + 120000) == 0);
	assert(ctx.calls == 0 && session.auth_recoveries == 0);

	/* 2) Configured LOID stalled in challenge: wait 10 s, trigger once per epoch,
	 *    back off to 30 s on attempt 2, then cap at MAX_RETRIES (2). */
	reset_session(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + PON_OAM_LOID_AUTH_STALL_BASE_MS - 1) == 0);
	assert(ctx.calls == 0);

	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + PON_OAM_LOID_AUTH_STALL_BASE_MS) == 1);
	assert(ctx.calls == 1 && session.auth_recoveries == 1 && session.auth_stall_retries == 1);
	/* Same registration epoch must not re-fire while waiting for kernel offline. */
	assert(pon_oam_poll_loid_recovery(&session, &loid_id, t0 + 60000) == 0);
	assert(ctx.calls == 1);

	/* Simulate MPCP offline + re-register (pon_oam_reset preserves retry count). */
	pon_oam_reset(&session);
	pon_oam_reset(&session);
	assert(session.auth_stall_retries == 1 && session.auth_recoveries == 1);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	/* Attempt 2 backs off to 3 * BASE_MS (30 s). */
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + PON_OAM_LOID_AUTH_STALL_BASE_MS) == 0);
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + 3 * PON_OAM_LOID_AUTH_STALL_BASE_MS - 1) == 0);
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + 3 * PON_OAM_LOID_AUTH_STALL_BASE_MS) == 2);
	assert(ctx.calls == 2 && session.auth_recoveries == 2 && session.auth_stall_retries == 2);

	/* Attempt 3 is blocked by retry cap even after 2 minutes. */
	pon_oam_reset(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(pon_oam_poll_loid_recovery(&session, &loid_id, t0 + 120000) == 0);
	assert(ctx.calls == 2);

	/* 3) Explicit Auth Accept (05 03) resets retry budget for future long-LOS recovery. */
	assert(send_result(&session, PON_OAM_CTC_AUTH_ACCEPT, 0, 0) == PON_OAM_HANDLED);
	assert(session.auth_stall_retries == 0);
	pon_oam_reset(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + PON_OAM_LOID_AUTH_STALL_BASE_MS) == 1);
	assert(ctx.calls == 3 && session.auth_recoveries == 3);

	/* 4) MAC-auth OLT pushing 3 CTC SETs completes auth even if a stale LOID is set,
	 *    so recovery never triggers. */
	reset_session(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	frame(data, PON_OAM_CTC_TYPE_SET);
	length = attribute(data, 22, 7, 0x1234);
	length = attribute(data, length, 9, 0x1234);
	length = attribute(data, length, 0xc7, 0x1234);
	assert(pon_oam_receive(&session, &loid_id, data, length, output) > PON_OAM_HANDLED);
	assert(session.auth == PON_AUTH_ACCEPTED && session.auth_succeeded);
	assert(pon_oam_poll_loid_recovery(&session, &loid_id, t0 + 60000) == 0);
	assert(ctx.calls == 3);

	/* 5) Explicit Auth Reject (05 04) suppresses recovery and resets retry counter. */
	reset_session(&session);
	establish_stable_discovery(&session, &loid_id);
	frame(data, PON_OAM_CTC_TYPE_AUTH);
	data[22] = PON_OAM_CTC_AUTH_CHALLENGE;
	data[23] = 0; data[24] = 1; data[25] = 1;
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(send_result(&session, PON_OAM_CTC_AUTH_REJECT, 1, 1) == PON_OAM_HANDLED);
	assert(pon_oam_poll_loid_recovery(&session, &loid_id, t0 + 60000) == 0);
	assert(ctx.calls == 3 && session.auth_stall_retries == 0);

	/* 6) Older kernel returning -ENOENT disables recovery cleanly without spamming. */
	ctx.next_result = -ENOENT;
	reset_session(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(pon_oam_poll_loid_recovery(&session, &loid_id,
					  t0 + PON_OAM_LOID_AUTH_STALL_BASE_MS) == -ENOENT);
	assert(ctx.calls == 4 && session.auth_recoveries == 0);
	pon_oam_reset(&session);
	establish_stable_discovery(&session, &loid_id);
	assert(pon_oam_receive(&session, &loid_id, data, 60, output) == 63);
	t0 = session.auth_challenge_boot_ms;
	assert(pon_oam_poll_loid_recovery(&session, &loid_id, t0 + 120000) == 0);
	assert(ctx.calls == 4);
}

int main(void)
{
	test_three_set_progress();
	test_progress_does_not_require_backend_success();
	test_selectors_get_and_bad_width_do_not_count();
	test_explicit_results_are_bounded_and_gate_progress();
	test_challenge_does_not_revoke_result();
	test_duration_and_reset();
	test_flags_regression_not_reintroduced();
	test_loid_challenge_and_non_loid_nak();
	test_post_auth_revision_and_vendor_tail_updates();
	test_initial_eval_revision_and_ctc_extensions();
	test_mac_discovery_grace_and_loid_guards();
	test_onu_sn_versions_and_ctc_dba();
	test_loid_auth_stall_recovery();
	puts("PASS: OEM SET progress/result gates, MAC grace fallback, LOID guards, ONU SN 0x30/0xc4/0xc5, CTC 0x0A DBA, LOID stall recovery");
	return 0;
}
