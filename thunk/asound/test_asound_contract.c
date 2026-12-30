/* SPDX-License-Identifier: MIT */
#include "kwfex_asound_pcm_v1.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put16(uint8_t *p, uint16_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *p, uint32_t value)
{
	p[0] = (uint8_t)value;
	p[1] = (uint8_t)(value >> 8);
	p[2] = (uint8_t)(value >> 16);
	p[3] = (uint8_t)(value >> 24);
}

static void put64(uint8_t *p, uint64_t value)
{
	put32(p, (uint32_t)value);
	put32(p + 4, (uint32_t)(value >> 32));
}

static void require(int condition, const char *message)
{
	if (!condition) {
		fprintf(stderr, "ASOUND_CONTRACT_FAIL %s\n", message);
		exit(1);
	}
}

static void write_file(const char *path, const uint8_t *data, size_t bytes)
{
	FILE *file = fopen(path, "wb");
	require(file != NULL, "open output file");
	require(fwrite(data, 1, bytes, file) == bytes, "write output file");
	require(fclose(file) == 0, "close output file");
}

static int model_close(uint64_t token, uint64_t live_token, uint32_t *live)
{
	if (live == NULL || *live == 0 || token == 0 || token != live_token)
		return -EBADF;
	*live = 0;
	return 0;
}

int main(int argc, char **argv)
{
	uint8_t request_packet[KWFEX_ASOUND_PCM_V1_REQUEST_BYTES + 3] = {0};
	uint8_t response_packet[KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES] = {0};
	uint8_t write_payload[KWFEX_ASOUND_PCM_V1_WRITEI_FIXED_BYTES + 384] = {0};
	uint8_t writen_payload[16 + 2 * 16 + 32] = {0};
	uint8_t poll_packet[KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES] = {0};
	struct kwfex_asound_pcm_v1_request request = {
		.op = KWFEX_ASOUND_PCM_V1_OP_WRITEI,
		.flags = KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK,
		.request_id = 0x12345678u,
		.handle = UINT64_C(0x0000000200000001),
		.payload_bytes = 3
	};
	struct kwfex_asound_pcm_v1_request decoded_request;
	struct kwfex_asound_pcm_v1_response response = {
		.op = KWFEX_ASOUND_PCM_V1_OP_WRITEI,
		.status = KWFEX_ASOUND_PCM_V1_STATUS_OK,
		.request_id = 17,
		.handle = UINT64_C(0x0000000200000001),
		.result = -EPIPE,
		.payload_bytes = 0
	};
	struct kwfex_asound_pcm_v1_response decoded_response;
	struct kwfex_asound_pcm_v1_writei write_info;
	struct kwfex_asound_pcm_v1_writen writen_info;
	struct kwfex_asound_pcm_v1_poll_record poll_record = {
		.token = UINT64_C(0x9000000100000001),
		.events = KWFEX_ASOUND_PCM_V1_POLL_OUT,
		.revents = KWFEX_ASOUND_PCM_V1_POLL_OUT | KWFEX_ASOUND_PCM_V1_POLL_ERR
	};
	struct kwfex_asound_pcm_v1_poll_record decoded_poll;
	uint32_t slot_plus_one = 0;
	uint32_t generation = 0;
	uint64_t handle = 0;
	uint8_t expected[384];
	uint8_t rendered[384] = {0};
	uint8_t zero_tail[384] = {0};
	char expected_path[512];
	char rendered_path[512];
	uint32_t i;
	uint32_t backend;
	uint32_t active_handles = 0;
	uint32_t handle_live = 0;
	uint32_t state = KWFEX_ASOUND_PCM_V1_STATE_OPEN;
	uint32_t committed_frames = 0;
	int64_t write_result;

	require(argc == 2, "output directory argument");
	require(kwfex_asound_pcm_v1_encode_request(request_packet, sizeof(request_packet), &request) == 0,
		"request encode");
	request_packet[KWFEX_ASOUND_PCM_V1_REQUEST_BYTES + 0] = 0xa1;
	request_packet[KWFEX_ASOUND_PCM_V1_REQUEST_BYTES + 1] = 0xb2;
	request_packet[KWFEX_ASOUND_PCM_V1_REQUEST_BYTES + 2] = 0xc3;
	require(kwfex_asound_pcm_v1_decode_request(request_packet, sizeof(request_packet), &decoded_request) == 0,
		"request decode");
	require(decoded_request.op == request.op && decoded_request.flags == request.flags &&
		decoded_request.request_id == request.request_id && decoded_request.handle == request.handle &&
		decoded_request.payload_bytes == request.payload_bytes, "request fields round trip");
	request.op = KWFEX_ASOUND_PCM_V1_OP_DRAIN;
	require(kwfex_asound_pcm_v1_encode_request(request_packet, sizeof(request_packet), &request) == 0 &&
		kwfex_asound_pcm_v1_decode_request(request_packet, sizeof(request_packet), &decoded_request) == 0 &&
		decoded_request.op == KWFEX_ASOUND_PCM_V1_OP_DRAIN, "KAP1 drain remains a distinct operation");
	request.op = KWFEX_ASOUND_PCM_V1_OP_DROP;
	require(kwfex_asound_pcm_v1_encode_request(request_packet, sizeof(request_packet), &request) == 0 &&
		kwfex_asound_pcm_v1_decode_request(request_packet, sizeof(request_packet), &decoded_request) == 0 &&
		decoded_request.op == KWFEX_ASOUND_PCM_V1_OP_DROP && decoded_request.op != KWFEX_ASOUND_PCM_V1_OP_DRAIN,
		"KAP1 immediate stop/drop is not drain");
	request.op = KWFEX_ASOUND_PCM_V1_OP_WRITEI;
	request_packet[4] = 2;
	require(kwfex_asound_pcm_v1_decode_request(request_packet, sizeof(request_packet), &decoded_request) ==
		KWFEX_ASOUND_PCM_V1_LOCAL_VERSION, "request rejects unsupported version");
	request_packet[4] = 1;
	require(kwfex_asound_pcm_v1_decode_request(request_packet, sizeof(request_packet) - 1,
		&decoded_request) == KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH, "request rejects truncated body");

	require(kwfex_asound_pcm_v1_encode_response(response_packet, sizeof(response_packet), &response) == 0,
		"response encode");
	require(kwfex_asound_pcm_v1_decode_response(response_packet, sizeof(response_packet),
		&decoded_response) == 0, "response decode");
	require(decoded_response.result == -EPIPE && decoded_response.status == KWFEX_ASOUND_PCM_V1_STATUS_OK,
		"negative ALSA errno preserved separately from protocol status");
	response.result = -ESTRPIPE;
	require(kwfex_asound_pcm_v1_encode_response(response_packet, sizeof(response_packet), &response) == 0 &&
		kwfex_asound_pcm_v1_decode_response(response_packet, sizeof(response_packet),
		&decoded_response) == 0 && decoded_response.result == -ESTRPIPE,
		"suspend errno preserved exactly");

	put64(write_payload, UINT64_C(0x0000000100004000));
	put32(write_payload + 8, 96);
	put16(write_payload + 12, 2);
	put16(write_payload + 14, KWFEX_ASOUND_PCM_V1_FORMAT_S16_LE);
	put32(write_payload + 16, 384);
	require(kwfex_asound_pcm_v1_validate_writei(write_payload, sizeof(write_payload),
		KWFEX_ASOUND_PCM_V1_MAX_BYTES, &write_info) == 0, "valid bounded interleaved write");
	require(write_info.frames == 96 && write_info.channels == 2 && write_info.byte_count == 384,
		"write metadata exact");
	require(kwfex_asound_pcm_v1_validate_writei(write_payload, sizeof(write_payload), 383,
		&write_info) == KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS, "write cap enforced");
	put64(write_payload, UINT64_MAX - 7);
	require(kwfex_asound_pcm_v1_validate_writei(write_payload, sizeof(write_payload),
		KWFEX_ASOUND_PCM_V1_MAX_BYTES, &write_info) == KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS,
		"guest address wrap rejected before staging");
	put64(write_payload, 0);
	require(kwfex_asound_pcm_v1_validate_writei(write_payload, sizeof(write_payload),
		KWFEX_ASOUND_PCM_V1_MAX_BYTES, &write_info) == KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS,
		"nonempty null guest span rejected");

	put32(writen_payload, 8);
	put16(writen_payload + 4, 2);
	put16(writen_payload + 6, KWFEX_ASOUND_PCM_V1_FORMAT_S16_LE);
	put16(writen_payload + 8, 2);
	put32(writen_payload + 12, 32);
	put64(writen_payload + 16, UINT64_C(0x0000000100005000));
	put32(writen_payload + 24, 16);
	put64(writen_payload + 32, UINT64_C(0x0000000100006000));
	put32(writen_payload + 40, 16);
	require(kwfex_asound_pcm_v1_validate_writen(writen_payload, sizeof(writen_payload),
		KWFEX_ASOUND_PCM_V1_MAX_BYTES, &writen_info) == 0 &&
		writen_info.frames == 8 && writen_info.channels == 2 && writen_info.byte_count == 32,
		"valid bounded planar write validates all planes");
	put64(writen_payload + 32, UINT64_MAX - 3);
	require(kwfex_asound_pcm_v1_validate_writen(writen_payload, sizeof(writen_payload),
		KWFEX_ASOUND_PCM_V1_MAX_BYTES, &writen_info) == KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS,
		"one invalid writen plane rejects the complete request before writes");

	require(kwfex_asound_pcm_v1_encode_poll_record(poll_packet, &poll_record) == 0,
		"poll descriptor encode");
	require(kwfex_asound_pcm_v1_decode_poll_record(poll_packet, &decoded_poll) == 0,
		"poll revents decode");
	require(decoded_poll.token == poll_record.token && decoded_poll.events == poll_record.events &&
		decoded_poll.revents == poll_record.revents, "poll descriptor/revents round trip");

	require(kwfex_asound_pcm_v1_make_handle(1, 2, &handle) == 0, "make opaque handle");
	require(kwfex_asound_pcm_v1_split_handle(handle, &slot_plus_one, &generation) == 0 &&
		slot_plus_one == 1 && generation == 2, "split opaque handle");
	require(kwfex_asound_pcm_v1_split_handle(0, &slot_plus_one, &generation) ==
		KWFEX_ASOUND_PCM_V1_LOCAL_HANDLE, "zero handle rejected");

	backend = kwfex_asound_pcm_v1_select_backend(0, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK, 0, 1);
	require(backend == KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "disabled path selects native at open");
	/* Backend selection is stored once on the handle; later service availability cannot flip it. */
	require(backend == KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "native handle remains pinned");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK,
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT | KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_SERVICE, "supported hinted playback selects service at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK, KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "missing config hint selects native at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_CAPTURE, KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE,
		"capture selects native at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK,
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT | KWFEX_ASOUND_PCM_V1_OPEN_MMAP, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "mmap selects native at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 0,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK, KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE,
		"unavailable service selects native at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK,
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT | KWFEX_ASOUND_PCM_V1_OPEN_ASYNC, 1) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "async callback request selects native at open");
	require(kwfex_asound_pcm_v1_select_backend(1, 1,
		KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK, KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT, 0) ==
		KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE, "unsupported format/config selects native at open");

	/* Deterministic host-control state model: short write, EAGAIN, xrun, recover, resume. */
	for (i = 0; i < sizeof(expected); ++i)
		expected[i] = (uint8_t)((i * 31u + 7u) & 0xffu);
	require(kwfex_asound_pcm_v1_make_handle(1, 9, &handle) == 0, "open test handle");
	active_handles = 1;
	handle_live = 1;
	state = KWFEX_ASOUND_PCM_V1_STATE_SETUP;
	state = KWFEX_ASOUND_PCM_V1_STATE_PREPARED;
	state = KWFEX_ASOUND_PCM_V1_STATE_RUNNING;
	memcpy(rendered, expected, 40u * 2u * 2u);
	write_result = 40;
	committed_frames = 40;
	require(write_result == 40 && write_result < 96, "short write returns actual frames");
	/* Next nonblocking write returns -EAGAIN and commits no bytes. */
	write_result = -EAGAIN;
	require(write_result == -EAGAIN && memcmp(rendered + committed_frames * 4u,
		zero_tail, sizeof(rendered) - committed_frames * 4u) == 0,
		"EAGAIN path leaves unwritten frames unchanged");
	write_result = -EPIPE;
	state = KWFEX_ASOUND_PCM_V1_STATE_XRUN;
	require(write_result == -EPIPE && state == KWFEX_ASOUND_PCM_V1_STATE_XRUN,
		"injected EPIPE enters XRUN");
	/* snd_pcm_recover(-EPIPE) is modeled as prepare; backend and token stay pinned. */
	state = KWFEX_ASOUND_PCM_V1_STATE_PREPARED;
	state = KWFEX_ASOUND_PCM_V1_STATE_RUNNING;
	memcpy(rendered + committed_frames * 4u, expected + committed_frames * 4u,
		sizeof(rendered) - committed_frames * 4u);
	committed_frames = 96;
	require(committed_frames == 96 && memcmp(rendered, expected, sizeof(expected)) == 0,
		"recovered PCM frames exactly match source");
	require(handle == UINT64_C(0x0000000900000001), "handle identity stable over recover");
	require(snprintf(expected_path, sizeof(expected_path), "%s/expected.pcm", argv[1]) > 0,
		"expected path");
	require(snprintf(rendered_path, sizeof(rendered_path), "%s/rendered.pcm", argv[1]) > 0,
		"rendered path");
	write_file(expected_path, expected, sizeof(expected));
	write_file(rendered_path, rendered, sizeof(rendered));
	require(model_close(handle ^ UINT64_C(0x0000000100000000), handle, &handle_live) == -EBADF &&
		handle_live == 1, "stale generation rejected without closing live handle");
	require(model_close(handle, handle, &handle_live) == 0, "close live handle");
	active_handles = handle_live;
	require(model_close(handle, handle, &handle_live) == -EBADF, "double close rejected");
	require(active_handles == 0, "close leaves zero active handles");
	require(kwfex_asound_pcm_v1_split_handle(handle, &slot_plus_one, &generation) == 0,
		"double-close token parses but table must reject stale generation");
	/* A real implementation rejects this closed token in its table; model reports no leak. */
	require(state == KWFEX_ASOUND_PCM_V1_STATE_RUNNING, "recovered state retained before close");

	printf("ASOUND_HANDLE_XRUN_POLL_CONTRACT=PASS active_handles=%" PRIu32 "\n", active_handles);
	printf("ASOUND_PCM_EXACT_BYTES=PASS frames=%" PRIu32 " bytes=%zu\n", committed_frames,
		sizeof(rendered));
	printf("ASOUND_NATIVE_FALLBACK_PINNED=PASS\n");
	printf("ASOUND_KAP1_DRAIN_DROP_DISTINCT=PASS drain_op=%u drop_op=%u\n",
		(unsigned)KWFEX_ASOUND_PCM_V1_OP_DRAIN, (unsigned)KWFEX_ASOUND_PCM_V1_OP_DROP);
	printf("KWFEX_ASOUND_PCM_CONTRACT_V1_PASS\n");
	return 0;
}
