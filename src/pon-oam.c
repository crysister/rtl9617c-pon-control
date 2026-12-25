// SPDX-License-Identifier: GPL-2.0-or-later
/* Native IEEE802.3ah discovery and CTC LOID/identity codec.
 * Protocol layouts cross-checked with CTC interoperability traces and RTL9617C OAM DAL.
 * Input/output are ordinary Ethernet frames; each Linux interface owns one LLID.
 */
#include <errno.h>
#include <string.h>
#include <syslog.h>
#include <time.h>
#include "pon-oam.h"

#define LOCAL_EVAL 0x0008
#define LOCAL_STABLE 0x0010
#define REMOTE_EVAL 0x0020
#define REMOTE_STABLE 0x0040

/* Per-frame diagnostics are gated; state transitions stay unconditional. */
#define oam_dbg(fmt, ...) do { \
	if (pon_oam_debug) \
		syslog(LOG_INFO, fmt, ##__VA_ARGS__); \
} while (0)

static uint64_t oam_ms(void)
{
	struct timespec time;

	clock_gettime(CLOCK_REALTIME, &time);
	return (uint64_t)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static uint64_t oam_boot_ms(void)
{
	struct timespec time;

	clock_gettime(CLOCK_BOOTTIME, &time);
	return (uint64_t)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}

static uint16_t be16(const uint8_t *data)
{
	return (uint16_t)data[0] << 8 | data[1];
}

static void set_be16(uint8_t *data, uint16_t value)
{
	data[0] = value >> 8;
	data[1] = value;
}

static bool ctc_oui(const uint8_t *oui)
{
	return !memcmp(oui, "\x11\x11\x11", 3) || !memcmp(oui, "\x00\x0d\xb6", 3);
}

/* CTC extension versions the stock ONU accepts, from the capability tables
 * at 0x4575a0 (A, five entries) and 0x4575b8 (B, ten entries) compared by
 * FUN_00417d9c.  Every entry is OUI 11:11:11 plus one of these version
 * bytes; the match checks no MAC and no LOID, so it only establishes the
 * extension tuple, never subscriber authorisation. */
static bool ctc_version_supported(uint8_t version)
{
	switch (version) {
	case 0x01: case 0x13: case 0x20: case 0x21: case 0x30:
	case 0xc1: case 0xc2: case 0xc3: case 0xc4: case 0xc5:
		return true;
	default:
		return false;
	}
}

void pon_oam_reset(struct pon_oam_session *session)
{
	session->have_peer = false;
	session->have_sent = false;
	session->local_echoed = false;
	session->extension_selected = false;
	/* The captured stock ONU does not advertise CTC OAM before the OLT
	 * selects an extension. Keep IEEE discovery clean first. */
	session->extension_advertised = false;
	session->extension_list_answered = false;
	session->extension_echo_answered = false;
	session->extension_quiet = false;
	session->extension_negotiated = false;
	session->last_information_ms = 0;
	session->discovery_stable_boot_ms = 0;
	session->auth_challenge_boot_ms = 0;
	session->auth_stall_triggered = false;
	session->extension_version = PON_OAM_CTC_EXT_VERSION_DEFAULT;
	memset(session->key, 0, sizeof(session->key));
	session->key_length = 0;
	session->dba_sets = 1;
	memset(session->dba_report, 0, sizeof(session->dba_report));
	memset(session->dba_thresholds, 0, sizeof(session->dba_thresholds));
	session->dba_report[0] = 0xff;
	for (size_t q = 0; q < 8; q++)
		session->dba_thresholds[0][q] = 0xffff;
	session->extension_oui[0] = 0x00;
	session->extension_oui[1] = 0x0d;
	session->extension_oui[2] = 0xb6;
	session->peer_flags = 0;
	session->auth = PON_AUTH_WAITING;
	session->auth_failure = 0;
	session->auth_succeeded = false;
	session->auth_result_seen = false;
	session->auth_source = PON_AUTH_SOURCE_NONE;
	session->auth_set_attributes = 0;
	session->auth_success_ms = 0;
	session->auth_success_boot_ms = 0;
	session->last_type5_ms = 0;
	session->last_type5_code = 0;
	session->provisioning_seen = false;
	session->generation++;
}

bool pon_oam_discovery_complete(const struct pon_oam_session *session)
{
	return session->have_peer && session->local_echoed && (session->peer_flags & LOCAL_STABLE);
}

uint16_t pon_oam_flags(const struct pon_oam_session *session)
{
	/* IEEE 802.3 clause 57 discovery flags only. Bit 1 is Dying Gasp;
	 * it is not a response marker. Normal stock Information frames
	 * (ref_tx_dump.txt:69,77,79,145) use 0x0050 after discovery. */
	uint16_t flags = session->have_peer ? LOCAL_STABLE : LOCAL_EVAL;

	if (session->peer_flags & LOCAL_STABLE)
		flags |= REMOTE_STABLE;
	else if (session->peer_flags & LOCAL_EVAL)
		flags |= REMOTE_EVAL;
	return flags;
}

static void local_information(const struct pon_oam_session *session,
			      const struct pon_oam_identity *identity, uint8_t *local)
{
	(void)session;
	/* IEEE 802.3 clause 57 Local Information TLV value (14 bytes), laid out
	 * the way both the Beijing Unicom OLT and the captured stock ONU do:
	 *   [0]     version/state   0x01
	 *   [1]     revision        0x00
	 *   [2..3]  PDU config      0x0001
	 *   [4]     OAM identification (0x14 on the stock unit, 0x0f on the OLT)
	 *   [5]     OUI byte 0x05
	 *   [6]     OUI byte 0xee
	 *   [7..12] vendor information: the ONU's own MAC address
	 *   [13]    trailing zero
	 *
	 * A previous revision hard-coded the captured stock constant, which
	 * embedded another unit's MAC.  The OLT echoed that
	 * address back in its Remote Information TLV, never matched it to the
	 * registered ONU, and kept sending deregister frames on its own timer.
	 * Build the vendor block from the live identity instead. */
	local[0] = 0x01;
	local[1] = 0x00;
	local[2] = 0x01;
	local[3] = 0x00;
	local[4] = 0x14;
	local[5] = 0x05;
	local[6] = 0xee;
	memcpy(local + 7, identity->mac, 6);
	local[13] = 0x00;
}

static void ethernet_header(const struct pon_oam_session *session, const struct pon_oam_identity *identity,
			    uint8_t *output, uint8_t code)
{
	static const uint8_t destination[6] = {1, 0x80, 0xc2, 0, 0, 2};

	memset(output, 0, PON_OAM_FRAME_MAX);
	memcpy(output, destination, 6);
	memcpy(output + 6, identity->mac, 6);
	output[12] = 0x88;
	output[13] = 9;
	output[14] = 3;
	/* CTC organization/auth responses use the stable flag set, matching
	 * ponwrt and the OLT's own CTC PDUs, not the IEEE discovery 0x0032. */
	set_be16(output + 15, code == 0xfe ? 0x0050 : pon_oam_flags(session));
	output[17] = code;
}

size_t pon_oam_information(struct pon_oam_session *session, const struct pon_oam_identity *identity,
			   uint8_t output[PON_OAM_FRAME_MAX])
{
	size_t offset = 18;

	ethernet_header(session, identity, output, 0);
	output[offset++] = 1;
	output[offset++] = PON_OAM_INFO_TLV_LEN;
	local_information(session, identity, output + offset);
	offset += PON_OAM_INFO_VALUE_LEN;
	if (session->have_peer) {
		oam_dbg("OAM info peer branch offset=%zu", offset);
		output[offset++] = 2;
		output[offset++] = PON_OAM_INFO_TLV_LEN;
		memcpy(output + offset, session->peer_local, PON_OAM_INFO_VALUE_LEN);
		offset += PON_OAM_INFO_VALUE_LEN;
	}
	if (session->extension_selected && !session->extension_echo_answered) {
		/* Stock frame 009 (ref_tx_dump.txt): fe 07 11 11 11 01 30 =
		 * OUI, fixed 0x01, the version the OLT selected.  The stock
		 * daemon answers the selection exactly once and then stops
		 * carrying the extension TLV: of 242 captured frames the TLV
		 * appeared in only the capability list and this echo.  Its
		 * discovery state machine reaches state 3 (0x48b3f0[idx]) and
		 * state 3 answers nothing; repeating the echo every second kept
		 * the OLT's CTC negotiation from ever settling. */
		output[offset++] = 0xfe;
		output[offset++] = PON_OAM_CTC_EXT_TLV_ECHO_BYTES;
		memcpy(output + offset, session->extension_oui, 3);
		output[offset + 3] = 1;
		output[offset + 4] = session->extension_version;
		offset += 5;
	} else if (session->extension_advertised && !session->extension_list_answered) {
		/* Stock frame 008: when the OLT lists its CTC versions, the ONU
		 * answers with its own list before the OLT selects one:
		 * fe 1b OUI 01 00 then OUI+{01,13,20,21,30}.  If the OLT only
		 * offered extended 0xc1..0xc5 versions, include stock table B
		 * so the OLT sees a common version to select. */
		static const uint8_t std_versions[] = {0x01, 0x13, 0x20, 0x21, 0x30};
		static const uint8_t ext_versions[] = {
			0x01, 0x13, 0x20, 0x21, 0x30, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5
		};
		const uint8_t *versions = session->extension_version > PON_OAM_CTC_EXT_VERSION_MAX
			? ext_versions : std_versions;
		size_t count = session->extension_version > PON_OAM_CTC_EXT_VERSION_MAX
			? sizeof(ext_versions) : sizeof(std_versions);
		size_t i;

		output[offset++] = 0xfe;
		output[offset++] = (uint8_t)(PON_OAM_CTC_EXT_TLV_ECHO_BYTES + count * 4);
		memcpy(output + offset, session->extension_oui, 3);
		output[offset + 3] = 1;
		output[offset + 4] = 0;
		offset += 5;
		for (i = 0; i < count; i++) {
			memcpy(output + offset, session->extension_oui, 3);
			output[offset + 3] = versions[i];
			offset += 4;
		}
	}
	offset += 2; /* end TLV and zero Ethernet padding */
	return offset < 60 ? 60 : offset;
}

void pon_oam_information_sent(struct pon_oam_session *session, const uint8_t *frame)
{
	memcpy(session->last_local, frame + 20, PON_OAM_INFO_VALUE_LEN);
	session->have_sent = true;
	session->tx_frames++;
	/* The capability list and the selection echo are each answered once.
	 * Only the echo retires the extension TLV: after the list the OLT still
	 * has to select a version, and the stock ONU carried the TLV in exactly
	 * two frames (the list and the echo) before its discovery state reached
	 * 3.  Retiring on the list instead suppressed the echo entirely. */
	if (session->extension_selected && !session->extension_echo_answered) {
		session->extension_list_answered = true;
		session->extension_echo_answered = true;
		session->extension_quiet = true;
		session->extension_advertised = false;
	} else if (session->extension_advertised && !session->extension_list_answered) {
		session->extension_list_answered = true;
		session->extension_advertised = false;
	}
}

static int receive_information(struct pon_oam_session *session, const uint8_t *input, size_t length)
{
	const uint8_t *local = NULL, *remote = NULL, *extension = NULL;
	uint16_t peer_flags;
	size_t offset;
	bool was_stable, peer_stable, peer_restarted, header_changed, remote_mismatch;

	for (offset = 18; offset < length;) {
		uint8_t type = input[offset], size;

		if (!type)
			break;
		if (offset + 2 > length)
			return -EMSGSIZE;
		size = input[offset + 1];
		if (size < 2 || offset + size > length)
			return -EMSGSIZE;
		if (type == 1 || type == 2) {
			if (size != PON_OAM_INFO_TLV_LEN || (type == 1 && local) || (type == 2 && remote))
				return -EPROTO;
			if (type == 1)
				local = input + offset + 2;
			else
				remote = input + offset + 2;
		} else if (type == 0xfe && size >= 7 && ctc_oui(input + offset + 2)) {
			if ((size - PON_OAM_CTC_EXT_TLV_ECHO_BYTES) % 4)
				return -EPROTO;
			extension = input + offset;
		}
		offset += size;
	}
	if (!local)
		return -EPROTO;
	session->last_information_ms = oam_ms();
	peer_flags = be16(input + 15);
	was_stable = session->have_peer && (session->peer_flags & LOCAL_STABLE);
	peer_stable = (peer_flags & LOCAL_STABLE) != 0;
	peer_restarted = was_stable && !peer_stable;
	/* During initial discovery (before peer reaches LOCAL_STABLE), IEEE 802.3ah
	 * expects the peer to increment revision (bytes 1..2) and update state
	 * (byte 3) as TLVs appear. Once LOCAL_STABLE, in-session revision updates,
	 * vendor-tail rewrites, and keepalive Information PDUs omitting the Remote
	 * TLV stay valid while the peer remains LOCAL_STABLE; only dropping
	 * LOCAL_STABLE, changing OAM version (byte 0) or stable state (byte 3), or
	 * echoing a mismatched Remote TLV resets the session. */
	header_changed = session->have_peer &&
		(local[0] != session->peer_local[0] ||
		 (was_stable && local[3] != session->peer_local[3]));
	remote_mismatch = remote && (!session->have_sent ||
				     memcmp(remote, session->last_local, PON_OAM_INFO_VALUE_LEN));
	if (peer_restarted || header_changed || (session->local_echoed && remote_mismatch))
		pon_oam_reset(session);
	memcpy(session->peer_local, local, PON_OAM_INFO_VALUE_LEN);
	session->have_peer = true;
	if (remote)
		session->local_echoed = session->have_sent &&
			!memcmp(remote, session->last_local, PON_OAM_INFO_VALUE_LEN);
	else if (!(was_stable && peer_stable && !header_changed))
		session->local_echoed = false;
	session->peer_flags = peer_flags;
	if (pon_oam_discovery_complete(session)) {
		if (!session->discovery_stable_boot_ms) {
			uint64_t boot = oam_boot_ms();

			session->discovery_stable_boot_ms = boot ? boot : 1;
		}
	} else {
		session->discovery_stable_boot_ms = 0;
	}
	if (extension) {
		unsigned int version = 0, extended = 0;

		if (extension[1] == PON_OAM_CTC_EXT_TLV_ECHO_BYTES) {
			/* 7-byte CTC selection TLV: fe 07 <oui:3> <ext_support:1> <ver:1>.
			 * Process even before local_echoed is established, and re-arm the
			 * one-shot echo whenever the OLT sends a selection TLV so lost
			 * echoes or OLTs repeating fe 07 always get answered while quiet
			 * keepalives without 0xFE stay silent. */
			if (extension[5] == 1 && extension[6]) {
				version = extension[6];
			} else if (extension[5] == 0) {
				session->extension_selected = false;
				session->extension_negotiated = false;
			}
		} else {
			/* OLT advertisements contain any number of OUI/version tuples.
			 * Prefer standard CTC versions (<= 0x30) when offered, falling
			 * back to supported extended versions (0xc1..0xc5). */
			for (offset = 7; offset + 4 <= extension[1]; offset += 4) {
				uint8_t cand = extension[offset + 3];

				if (!ctc_oui(extension + offset))
					continue;
				if (cand <= PON_OAM_CTC_EXT_VERSION_MAX && cand > version)
					version = cand;
				else if (ctc_version_supported(cand) && cand > extended)
					extended = cand;
			}
			if (!version)
				version = extended;
		}
		if (version) {
			oam_dbg("CTC info ext size=%u version=0x%02x selected=%u echoed=%u",
				extension[1], version, extension[1] == PON_OAM_CTC_EXT_TLV_ECHO_BYTES,
				session->local_echoed);
			memcpy(session->extension_oui, extension + 2, 3);
			session->extension_selected = extension[1] == PON_OAM_CTC_EXT_TLV_ECHO_BYTES;
			session->extension_advertised = extension[1] > PON_OAM_CTC_EXT_TLV_ECHO_BYTES;
			/* FUN_00417d9c/FUN_0041c29c establish an extension tuple,
			 * not subscriber authorisation.  Keep the negotiation
			 * result separate from the type-5 auth result. */
			session->extension_negotiated = ctc_oui(extension + 2) &&
				extension[5] == 1 && ctc_version_supported(extension[6]);
			/* A fresh OLT advertisement (size > 7) restarts the
			 * negotiation, so the one-shot list/echo answers become
			 * pending again. A 7-byte selection TLV re-arms the
			 * echo once for this incoming request. */
			if (session->extension_advertised) {
				session->extension_list_answered = false;
				session->extension_echo_answered = false;
				session->extension_quiet = false;
			} else if (session->extension_selected) {
				session->extension_echo_answered = false;
				session->extension_quiet = false;
			}
			session->extension_version = version;
		}
	}
	return 0;
}

static void identity_field(uint8_t *output, size_t width, const uint8_t *value, size_t capacity)
{
	size_t length = strnlen((const char *)value, capacity);

	if (length > width)
		length = width;
	memset(output, 0, width - length);
	memcpy(output + width - length, value, length);
}

uint64_t pon_oam_auth_duration_ms(const struct pon_oam_session *session, uint64_t now_ms)
{
	if (!session->auth_succeeded || session->auth != PON_AUTH_ACCEPTED ||
	    now_ms < session->auth_success_boot_ms)
		return 0;
	return now_ms - session->auth_success_boot_ms;
}

static void auth_accept(struct pon_oam_session *session, enum pon_oam_auth_source source)
{
	session->auth = PON_AUTH_ACCEPTED;
	session->auth_failure = 0;
	session->last_auth_failure = 0;
	session->last_auth_failure_ms = 0;
	session->auth_succeeded = true;
	session->auth_source = source;
	/* eponoamd FUN_00416460/0041649c stores CLOCK_BOOTTIME and exposes
	 * elapsed time, not the wall-clock time at which success happened. */
	session->auth_success_boot_ms = oam_boot_ms();
	session->auth_success_ms = oam_ms();
	session->auth_successes++;
	session->auth_stall_retries = 0;
	session->auth_stall_triggered = false;
}

const char *pon_oam_auth_mode(const struct pon_oam_session *session, bool loid_configured)
{
	/* Explicit type-5 verdict proves OLT-enforced LOID authentication. */
	if (session->auth_result_seen)
		return "loid";
	/* CTC SET provisioning or settled quiet discovery without a type-5
	 * verdict is MAC-mode authentication (matches stock eponoamd
	 * auth_mode == 3 even if the OLT sent probing 05 01 challenges). */
	if (session->auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS ||
	    session->auth_source == PON_AUTH_SOURCE_MAC_DISCOVERY)
		return "mac";
	/* Pending challenge or configured LOID awaits a LOID verdict. */
	if (session->auth == PON_AUTH_CHALLENGE || loid_configured)
		return "loid";
	return "none";
}

/* Pure MAC-auth OLTs may send zero or fewer than three CTC SET attributes and
 * never emit a CTC type-5 verdict.  Accept MAC-mode discovery only after IEEE
 * 802.3ah discovery stays stable for PON_OAM_MAC_AUTH_SETTLE_MS with no LOID
 * configured and zero type-5 activity, preventing premature green flashes on
 * LOID-authenticated lines before the OLT sends its type-5 challenge. */
bool pon_oam_poll_mac_auth(struct pon_oam_session *session,
			   const struct pon_oam_identity *identity,
			   uint64_t now_boot_ms)
{
	if (!session || !identity)
		return false;
	if (session->auth != PON_AUTH_WAITING)
		return false;
	if (identity->loid_configured)
		return false;
	if (session->auth_result_seen || session->auth_challenges || session->auth_results)
		return false;
	if (!pon_oam_discovery_complete(session) || !session->discovery_stable_boot_ms)
		return false;
	if (now_boot_ms < session->discovery_stable_boot_ms ||
	    now_boot_ms - session->discovery_stable_boot_ms < PON_OAM_MAC_AUTH_SETTLE_MS)
		return false;
	auth_accept(session, PON_AUTH_SOURCE_MAC_DISCOVERY);
	return true;
}

/* Bounded protocol-level recovery when an OLT stalls indefinitely after
 * issuing a LOID Auth Challenge (05 01) and receiving our reply (05 02)
 * while keeping 1 Hz IEEE Information keepalives alive.
 *
 * Returns:
 *   0   nothing to do
 *   >0  single-LLID MPCP re-registration requested (attempt 1..MAX_RETRIES)
 *   <0  backend deregister failed (-errno)
 */
int pon_oam_poll_loid_recovery(struct pon_oam_session *session,
			       const struct pon_oam_identity *identity,
			       uint64_t now_boot_ms)
{
	uint64_t threshold_ms;
	int ret;

	if (!session || !identity || !identity->deregister_llid)
		return 0;
	if (!identity->loid_configured)
		return 0;
	if (session->auth != PON_AUTH_CHALLENGE ||
	    session->auth_result_seen || session->auth_succeeded)
		return 0;
	if (session->auth_stall_triggered ||
	    session->auth_stall_retries >= PON_OAM_LOID_AUTH_STALL_MAX_RETRIES)
		return 0;
	if (!pon_oam_discovery_complete(session) ||
	    (!session->extension_negotiated && !session->extension_selected))
		return 0;
	if (!session->auth_challenge_boot_ms ||
	    now_boot_ms < session->auth_challenge_boot_ms)
		return 0;
	/* First recovery after 10 s; second backs off to 30 s, then stops. */
	threshold_ms = (uint64_t)PON_OAM_LOID_AUTH_STALL_BASE_MS *
		(1U + 2U * session->auth_stall_retries);
	if (now_boot_ms - session->auth_challenge_boot_ms < threshold_ms)
		return 0;

	session->auth_stall_triggered = true;
	ret = identity->deregister_llid(identity->backend_context);
	if (ret == -ENOENT || ret == -EOPNOTSUPP) {
		/* Older kernel without per-LLID epon_deregister: disable quietly. */
		session->auth_stall_retries = PON_OAM_LOID_AUTH_STALL_MAX_RETRIES;
		return ret;
	}
	if (ret < 0)
		return ret;
	session->auth_stall_retries++;
	session->auth_recoveries++;
	return (int)session->auth_stall_retries;
}

static void auth_set_progress(struct pon_oam_session *session, uint8_t branch)
{
	/* Stock eponoamd (0x418728..0x4187d0, 0x415648..0x415750): selector
	 * branches 36/37 do not count.  Three bounded attributes from
	 * 07/09/c7/c9 complete the pending state as MAC mode whenever no
	 * explicit type-5 accept/reject verdict has arrived (auth_mode_state
	 * 0x48b670 == 0).  Note that stock eponoamd intentionally does NOT
	 * lock out 3-SET progress on 05 01 challenges because real MAC-auth
	 * OLTs frequently send probing 05 01 frames with no 05 03/05 04 before
	 * or during CTC SET provisioning. */
	if (session->auth_result_seen ||
	    session->auth == PON_AUTH_REJECTED ||
	    session->auth_source == PON_AUTH_SOURCE_CTC_SET_PROGRESS ||
	    (branch != 7 && branch != 9 && branch != 0xc7 && branch != 0xc9))
		return;
	if (++session->auth_set_attributes == 3) {
		if (session->auth == PON_AUTH_ACCEPTED &&
		    session->auth_source == PON_AUTH_SOURCE_MAC_DISCOVERY)
			session->auth_source = PON_AUTH_SOURCE_CTC_SET_PROGRESS;
		else
			auth_accept(session, PON_AUTH_SOURCE_CTC_SET_PROGRESS);
	}
}

static int receive_auth(struct pon_oam_session *session, const struct pon_oam_identity *identity,
			const uint8_t *input, size_t length, uint8_t *output)
{
	uint8_t code;
	uint8_t auth_type;
	uint16_t size;

	if (length < 25)
		return -EMSGSIZE;
	code = input[22];
	size = be16(input + 23);
	/* CTC field interoperability: 0101 encodes an implicit type1 challenge. */
	if (!(code == PON_OAM_CTC_AUTH_CHALLENGE && size == PON_OAM_CTC_AUTH_IMPLICIT_TYPE1) &&
	    size > length - 25)
		return -EMSGSIZE;
	if (code == PON_OAM_CTC_AUTH_ACCEPT) {
		/* Stock FUN_00419c5c accepts any bounded code-3 body.  If a
		 * provisional MAC-mode accept fired earlier, upgrade the
		 * source to CTC_RESULT without double-counting auth_successes. */
		bool was_provisional = session->auth == PON_AUTH_ACCEPTED &&
			!session->auth_result_seen;

		session->auth_result_seen = true;
		session->auth_set_attributes = 0;
		session->auth_stall_retries = 0;
		session->auth_stall_triggered = false;
		if (was_provisional) {
			session->auth_failure = 0;
			session->last_auth_failure = 0;
			session->last_auth_failure_ms = 0;
			session->auth_succeeded = true;
			session->auth_source = PON_AUTH_SOURCE_CTC_RESULT;
			session->auth_success_boot_ms = oam_boot_ms();
			session->auth_success_ms = oam_ms();
		} else {
			auth_accept(session, PON_AUTH_SOURCE_CTC_RESULT);
		}
		session->last_type5_code = PON_OAM_CTC_AUTH_ACCEPT;
		session->last_type5_ms = oam_ms();
		session->auth_results++;
		return PON_OAM_HANDLED;
	}
	if (code == PON_OAM_CTC_AUTH_REJECT) {
		if (size < 1)
			return -EPROTO;
		if (!session->auth_result_seen && session->auth_succeeded &&
		    session->auth_successes > 0)
			session->auth_successes--;
		session->auth_result_seen = true;
		session->auth_source = PON_AUTH_SOURCE_CTC_RESULT;
		session->auth_set_attributes = 0;
		session->auth_stall_retries = 0;
		session->auth_stall_triggered = false;
		session->auth = PON_AUTH_REJECTED;
		session->auth_succeeded = false;
		session->auth_success_ms = 0;
		session->auth_success_boot_ms = 0;
		session->last_type5_code = PON_OAM_CTC_AUTH_REJECT;
		session->last_type5_ms = oam_ms();
		session->auth_failure = input[25];
		session->last_auth_failure = input[25];
		session->last_auth_failure_ms = session->last_type5_ms;
		session->auth_results++;
		session->auth_failures++;
		return PON_OAM_HANDLED;
	}
	/* Align with stock eponoamd: accept any bounded challenge body (>= 1 byte)
	 * as well as the implicit 0x0101 form, taking auth_type from input[25]. */
	if (code != PON_OAM_CTC_AUTH_CHALLENGE || size < 1)
		return -EPROTO;
	auth_type = size == PON_OAM_CTC_AUTH_IMPLICIT_TYPE1 ? PON_OAM_CTC_AUTH_TYPE_LOID : input[25];
	/* Stock challenge handling (0x418d60) replies without overwriting an
	 * explicit type-5 result or active CTC 3-SET provisioning (some
	 * MAC-auth OLTs send probing 05 01 frames alongside CTC SETs and never
	 * emit 05 03/05 04).  Only revoke a quiet MAC_DISCOVERY fallback (no
	 * 3-SET provisioning yet) so a slow LOID OLT is never masked. */
	if (!session->auth_result_seen) {
		if (session->auth_source == PON_AUTH_SOURCE_MAC_DISCOVERY &&
		    session->auth_succeeded) {
			if (session->auth_successes > 0)
				session->auth_successes--;
			session->auth_succeeded = false;
			session->auth_source = PON_AUTH_SOURCE_NONE;
			session->auth_success_ms = 0;
			session->auth_success_boot_ms = 0;
		}
		if (!session->auth_succeeded) {
			session->auth = PON_AUTH_CHALLENGE;
			session->auth_failure = 0;
			if (!session->auth_challenge_boot_ms) {
				uint64_t boot = oam_boot_ms();

				session->auth_challenge_boot_ms = boot ? boot : 1;
			}
		}
	}
	session->auth_challenges++;
	session->last_type5_code = PON_OAM_CTC_AUTH_CHALLENGE;
	session->last_type5_ms = oam_ms();
	output[21] = PON_OAM_CTC_TYPE_AUTH;
	output[22] = PON_OAM_CTC_AUTH_REPLY_ACTION;
	if (auth_type == PON_OAM_CTC_AUTH_TYPE_LOID) {
		oam_dbg("CTC auth reply method=1 configured=%u", identity->loid_configured);
		/* Reference wire format (captured from the stock ONU):
		 * 05 02 | size 0x25 | method 1 | LOID 24 right-aligned |
		 * password 12 right-aligned | one trailing zero = 63 bytes.
		 * When no LOID is configured, answer with empty (zero-padded) fields
		 * rather than hardcoded default credentials so MAC-auth OLTs do not
		 * drop the LLID on challenge timeout while avoiding default logins. */
		set_be16(output + 23, PON_OAM_CTC_AUTH_BODY_BYTES);
		output[25] = PON_OAM_CTC_AUTH_TYPE_LOID;
		if (identity->loid_configured) {
			identity_field(output + PON_OAM_CTC_AUTH_LOID_OFFSET, PON_OAM_CTC_LOID_BYTES,
				       identity->loid, sizeof(identity->loid));
			identity_field(output + PON_OAM_CTC_AUTH_PASSWORD_OFFSET, PON_OAM_CTC_PASSWORD_BYTES,
				       identity->password, sizeof(identity->password));
		} else {
			memset(output + PON_OAM_CTC_AUTH_LOID_OFFSET, 0, PON_OAM_CTC_LOID_BYTES);
			memset(output + PON_OAM_CTC_AUTH_PASSWORD_OFFSET, 0, PON_OAM_CTC_PASSWORD_BYTES);
		}
		output[PON_OAM_CTC_AUTH_REPLY_BYTES - 1] = 0;
		return PON_OAM_CTC_AUTH_REPLY_BYTES;
	}
	/* Non-LOID challenge method: respond with CTC auth type 2 (NAK)
	 * requesting type 1 (LOID), zero-padded to the 60-byte Ethernet
	 * minimum frame size so both Netlink and AF_PACKET fallback send
	 * a valid frame (matches stock eponoamd 0x416670 and PonWRT). */
	set_be16(output + 23, PON_OAM_CTC_AUTH_NON_LOID_BYTES);
	output[25] = PON_OAM_CTC_AUTH_METHOD_NON_LOID;
	output[26] = PON_OAM_CTC_AUTH_TYPE_LOID;
	return PON_OAM_CTC_AUTH_NON_LOID_REPLY_BYTES;
}

/* A zero width encodes 128 data bytes. Longer values repeat the descriptor,
 * as in the board's eponoamd:0x4162ec; the high bit denotes an indication. */
static int variable_reply(uint8_t *output, size_t offset, uint8_t branch,
			 uint16_t leaf, const uint8_t *data, size_t size, uint8_t indication)
{
	size_t count;
	size_t position = 0;

	if (!data)
		size = 0;
	count = data && size ? (size + 127) / 128 : 1;
	if (offset + count * 4 + size > PON_OAM_FRAME_MAX)
		return -EMSGSIZE;
	do {
		size_t chunk = size - position > 128 ? 128 : size - position;

		output[offset++] = branch;
		set_be16(output + offset, leaf);
		offset += 2;
		output[offset++] = data ? (chunk == 128 ? 0 : chunk) : indication;
		if (data) {
			memcpy(output + offset, data + position, chunk);
			offset += chunk;
			position += chunk;
		}
	} while (position < size);
	return offset;
}

static int receive_variables(struct pon_oam_session *session,
	const struct pon_oam_identity *identity, const uint8_t *input,
	size_t length, uint8_t *output, bool set)
{
	uint8_t onu[54] = {}, value[PON_OAM_FRAME_MAX];
	struct pon_oam_request request = {.version = session->extension_version};
	size_t position = 22, offset = 22;
	bool variables = false;

	memcpy(onu, identity->vendor, 4);
	memcpy(onu + 4, identity->model, 4);
	memcpy(onu + 8, identity->mac, 6);
	identity_field(onu + 14, 8, identity->hardware, sizeof(identity->hardware));
	identity_field(onu + 22, 16, identity->software, sizeof(identity->software));
	identity_field(onu + 38, 16, identity->equipment, sizeof(identity->equipment));
	output[21] = set ? 4 : 2;
	while (position < length && input[position]) {
		const uint8_t *data = NULL;
		size_t size = 0;
		uint8_t indication = 0x87;
		int result;

		if (position + 3 > length)
			return -EMSGSIZE;
		request.branch = input[position];
		request.leaf = be16(input + position + 1);
		oam_dbg("CTC %s branch=%02x leaf=%04x",
			set ? "set" : "get", request.branch, request.leaf);
		if (request.branch == 0x36 || request.branch == 0x37) {
			size_t width = request.branch == 0x36 ? 5 : 8;

			if (position + width > length || input[position + 3] != width - 4)
				return -EPROTO;
			if (offset + width > PON_OAM_FRAME_MAX)
				return -EMSGSIZE;
			memcpy(output + offset, input + position, width);
			request.object = input + position;
			request.object_size = width;
			offset += width;
			position += width;
			continue;
		}
		position += 3;
		request.parameters = NULL;
		request.parameter_size = 0;
		if (set) {
			/* These two actions have no width or data in the stock table. */
			bool no_data = (request.branch == 0xc9 && request.leaf == 1) ||
				(request.branch == 9 && request.leaf == 0xb);
			if (!no_data) {
				for (;;) {
					size_t chunk;

					if (position == length || input[position] & 0x80)
						return -EPROTO;
					chunk = input[position++] ? input[position - 1] : 128;
					if (position + chunk > length || size + chunk > sizeof(value))
						return -EMSGSIZE;
					memcpy(value + size, input + position, chunk);
					size += chunk;
					position += chunk;
					if (chunk != 128 || position + 3 >= length ||
					    input[position] != request.branch ||
					    be16(input + position + 1) != request.leaf)
						break;
					position += 3;
				}
			}
			auth_set_progress(session, request.branch);
			if (identity->set_parameter) {
				indication = identity->set_parameter(identity->backend_context, &request, value, size);
				oam_dbg("CTC set branch=%02x leaf=%04x size=%zu indication=%02x",
					request.branch, request.leaf, size, indication);
			}
		} else {
			/* AlarmThreshold Get carries its two-byte alarm ID, not another
			 * variable descriptor (stock eponoamd:0x417ba0). */
			if (request.branch == 0xc7 && request.leaf == 0x82) {
				if (position + 3 > length || input[position] != 2)
					return -EPROTO;
				request.parameters = input + position + 1;
				request.parameter_size = 2;
				position += 3;
			}
			if (request.branch == 0xc7 && request.leaf == 1) {
				data = onu;
				/* Stock eponoamd onuSn_get (0x41e1bc..0x41e220) appends
				 * the 16-byte Equipment ID (54 bytes total) for CTC 3.0
				 * (0x30) and extended provincial versions 0xc4 and 0xc5. */
				size = (session->extension_version == 0x30 ||
					session->extension_version == 0xc4 ||
					session->extension_version == 0xc5) ? sizeof(onu) : 38;
			} else if (request.branch == 0xc7 && request.leaf == 3) {
				/* Stock chipset descriptor: vendor 0x0479, RTL9607 family
				 * 0x960701, CTC revision bytes 09/08, silicon revision 0. */
				static const uint8_t chipset[8] = {0x04, 0x79, 0x96, 0x07, 0x01, 0x09, 0x08, 0x00};

				data = chipset;
				size = sizeof(chipset);
			} else if (request.branch == 0xc7 && request.leaf == 2) {
				/* FirmwareVer is three version octets; the software identity
				 * string belongs to ONU SN (stock eponoamd:0x41e518). */
				data = identity->firmware;
				size = sizeof(identity->firmware);
			} else if (identity->get_parameter) {
				result = identity->get_parameter(identity->backend_context, &request, value, sizeof(value));
				if (result >= 0 && (size_t)result <= sizeof(value)) {
					data = value;
					size = result;
				} else if (result == -EOPNOTSUPP) {
					indication = 0x86;
				}
			}
		}
		result = variable_reply(output, offset, request.branch, request.leaf, data, size, indication);
		if (result < 0)
			return result;
		offset = result;
		variables = true;
	}
	if (!variables)
		return PON_OAM_IGNORED;
	/* CTC GET/SET responses end with a zero terminator (ponwrt ctc.rs). */
	if (offset >= PON_OAM_FRAME_MAX)
		return -EMSGSIZE;
	output[offset++] = 0;
	return offset < 60 ? 60 : offset;
}

static int receive_churning(struct pon_oam_session *session, const struct pon_oam_identity *identity,
	const uint8_t *input, size_t length, uint8_t *output)
{
	int size;

	if (length < 24 || input[22] != 0 || input[23] > 1)
		return -EPROTO;
	if (!identity->churning_key)
		return -EOPNOTSUPP;
	if (session->key_index != input[23])
		session->key_length = 0;
	size = identity->churning_key(identity->backend_context, input[23] ^ 1,
		session->key, session->key_length);
	if (size < 0)
		return size;
	session->key_index = input[23];
	session->key_length = size;
	output[21] = 9;
	output[22] = 1;
	output[23] = input[23] ^ 1;
	memcpy(output + 24, session->key, size);
	return 60;
}

static size_t encode_dba_sets(const struct pon_oam_session *session, uint8_t *output, size_t offset)
{
	uint8_t s, q;

	output[offset++] = (uint8_t)(session->dba_sets + 1);
	for (s = 0; s < session->dba_sets && s < PON_OAM_CTC_DBA_MAX_SETS; s++) {
		uint8_t report = session->dba_report[s];

		output[offset++] = report;
		for (q = 0; q < 8; q++) {
			if ((report >> q) & 1) {
				set_be16(output + offset, session->dba_thresholds[s][q]);
				offset += 2;
			}
		}
	}
	return offset;
}

/* CTC 2.1/3.0 extended opcode 0x0A (DBA queue-set report thresholds), matching
 * stock eponoamd 0x41a628 / 0x417204 / 0x416b8c. */
static int receive_dba(struct pon_oam_session *session, const uint8_t *input,
		       size_t length, uint8_t *output)
{
	uint8_t code;
	size_t offset = 23;

	if (length < 23)
		return -EMSGSIZE;
	code = input[22];
	output[21] = PON_OAM_CTC_TYPE_DBA;
	if (code == PON_OAM_CTC_DBA_GET_REQ) {
		output[22] = PON_OAM_CTC_DBA_GET_RESP;
		offset = encode_dba_sets(session, output, 23);
		return offset < 60 ? 60 : (int)offset;
	}
	if (code == PON_OAM_CTC_DBA_SET_REQ) {
		uint8_t wire_sets, num_sets, s, q;
		uint8_t report[PON_OAM_CTC_DBA_MAX_SETS] = {};
		uint16_t thresholds[PON_OAM_CTC_DBA_MAX_SETS][8] = {};
		size_t pos = 24;

		if (length < 24)
			return -EMSGSIZE;
		wire_sets = input[23];
		if (wire_sets < 2 || wire_sets > PON_OAM_CTC_DBA_MAX_SETS + 1)
			return -EPROTO;
		num_sets = (uint8_t)(wire_sets - 1);
		for (s = 0; s < num_sets; s++) {
			size_t need = 0;

			if (pos >= length)
				return -EMSGSIZE;
			report[s] = input[pos++];
			for (q = 0; q < 8; q++)
				if ((report[s] >> q) & 1)
					need += 2;
			if (pos + need > length)
				return -EMSGSIZE;
			for (q = 0; q < 8; q++) {
				if ((report[s] >> q) & 1) {
					thresholds[s][q] = be16(input + pos);
					pos += 2;
				}
			}
		}
		session->dba_sets = num_sets;
		memcpy(session->dba_report, report, sizeof(report));
		memcpy(session->dba_thresholds, thresholds, sizeof(thresholds));
		output[22] = PON_OAM_CTC_DBA_SET_RESP;
		output[23] = 1; /* Set ACK */
		offset = encode_dba_sets(session, output, 24);
		return offset < 60 ? 60 : (int)offset;
	}
	return -EPROTO;
}

int pon_oam_receive(struct pon_oam_session *session, const struct pon_oam_identity *identity,
		    const uint8_t *input, size_t length, uint8_t output[PON_OAM_FRAME_MAX])
{
	int ret;

	if (length < 18 || length > PON_OAM_FRAME_MAX || input[12] != 0x88 || input[13] != 9 || input[14] != 3)
		return -EPROTO;
	session->rx_frames++;
	if (!input[17]) {
		ret = receive_information(session, input, length);
		if (ret >= 0)
			(void)pon_oam_poll_mac_auth(session, identity, oam_boot_ms());
		return ret < 0 ? ret : PON_OAM_HANDLED;
	}
	if (input[17] != 0xfe)
		return PON_OAM_IGNORED;
	if (length < 22)
		return -EMSGSIZE;
	if (!ctc_oui(input + 18) ||
	    (input[21] != PON_OAM_CTC_TYPE_GET && input[21] != PON_OAM_CTC_TYPE_SET &&
	     input[21] != PON_OAM_CTC_TYPE_AUTH && input[21] != PON_OAM_CTC_TYPE_CHURNING &&
	     input[21] != PON_OAM_CTC_TYPE_DBA))
		return PON_OAM_IGNORED;
	/* OLT may issue CTC variable/auth requests while the IEEE discovery
	 * session is still settling; responding keeps the CTC session alive. */
	ethernet_header(session, identity, output, 0xfe);
	memcpy(output + 18, input + 18, 3);
	if (input[21] == PON_OAM_CTC_TYPE_AUTH)
		ret = receive_auth(session, identity, input, length, output);
	else if (input[21] == PON_OAM_CTC_TYPE_CHURNING)
		ret = receive_churning(session, identity, input, length, output);
	else if (input[21] == PON_OAM_CTC_TYPE_DBA)
		ret = receive_dba(session, input, length, output);
	else if (input[21] == PON_OAM_CTC_TYPE_GET)
		ret = receive_variables(session, identity, input, length, output, false);
	else
		ret = receive_variables(session, identity, input, length, output, true);
	if (ret > PON_OAM_IGNORED) {
		session->extension_selected = true;
		memcpy(session->extension_oui, input + 18, 3);
	}
	/* GET/SET/DBA traffic is provisioning evidence only.  Information
	 * OUI/version negotiation is separate; only an explicit type-5
	 * confirmation updates the LOID authentication result. */
	if (ret > PON_OAM_IGNORED && (input[21] == PON_OAM_CTC_TYPE_GET ||
				      input[21] == PON_OAM_CTC_TYPE_SET ||
				      input[21] == PON_OAM_CTC_TYPE_DBA))
		session->provisioning_seen = true;
	if (ret > PON_OAM_IGNORED)
		(void)pon_oam_poll_mac_auth(session, identity, oam_boot_ms());
	return ret;
}
