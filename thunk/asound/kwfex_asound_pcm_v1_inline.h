/* SPDX-License-Identifier: MIT */
#ifndef KWFEX_ASOUND_PCM_V1_INLINE_H
#define KWFEX_ASOUND_PCM_V1_INLINE_H

/* Included by the public header in static-inline mode and by the .c file once. */
#if defined(KWFEX_ASOUND_PCM_V1_STATIC_INLINE)
#define KWFEX_ASOUND_PCM_V1_API static inline
#else
#define KWFEX_ASOUND_PCM_V1_API
#endif

static inline uint16_t kwfex_asound_pcm_v1_get_u16(const uint8_t *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t kwfex_asound_pcm_v1_get_u32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
		((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t kwfex_asound_pcm_v1_get_u64(const uint8_t *p)
{
	return (uint64_t)kwfex_asound_pcm_v1_get_u32(p) |
		((uint64_t)kwfex_asound_pcm_v1_get_u32(p + 4) << 32);
}

static inline void kwfex_asound_pcm_v1_put_u16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static inline void kwfex_asound_pcm_v1_put_u32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static inline void kwfex_asound_pcm_v1_put_u64(uint8_t *p, uint64_t v)
{
	kwfex_asound_pcm_v1_put_u32(p, (uint32_t)v);
	kwfex_asound_pcm_v1_put_u32(p + 4, (uint32_t)(v >> 32));
}

static inline int kwfex_asound_pcm_v1_valid_op(uint16_t op)
{
	return op >= KWFEX_ASOUND_PCM_V1_OP_OPEN && op <= KWFEX_ASOUND_PCM_V1_OP_START;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_encode_request(
	uint8_t *out, size_t out_bytes, const struct kwfex_asound_pcm_v1_request *request)
{
	if (out == NULL || request == NULL || out_bytes < KWFEX_ASOUND_PCM_V1_REQUEST_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	if (!kwfex_asound_pcm_v1_valid_op(request->op))
		return KWFEX_ASOUND_PCM_V1_LOCAL_OPERATION;
	if (request->payload_bytes > KWFEX_ASOUND_PCM_V1_MAX_PAYLOAD_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	if ((request->flags & (uint16_t)~(KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK |
		KWFEX_ASOUND_PCM_V1_OPEN_MMAP | KWFEX_ASOUND_PCM_V1_OPEN_ASYNC |
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT)) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_FLAGS;
	out[0] = KWFEX_ASOUND_PCM_V1_MAGIC_0;
	out[1] = KWFEX_ASOUND_PCM_V1_MAGIC_1;
	out[2] = KWFEX_ASOUND_PCM_V1_MAGIC_2;
	out[3] = KWFEX_ASOUND_PCM_V1_MAGIC_3;
	kwfex_asound_pcm_v1_put_u16(out + 4, KWFEX_ASOUND_PCM_V1_VERSION);
	kwfex_asound_pcm_v1_put_u16(out + 6, KWFEX_ASOUND_PCM_V1_REQUEST_BYTES);
	kwfex_asound_pcm_v1_put_u16(out + 8, request->op);
	kwfex_asound_pcm_v1_put_u16(out + 10, request->flags);
	kwfex_asound_pcm_v1_put_u32(out + 12, request->request_id);
	kwfex_asound_pcm_v1_put_u64(out + 16, request->handle);
	kwfex_asound_pcm_v1_put_u32(out + 24, request->payload_bytes);
	kwfex_asound_pcm_v1_put_u32(out + 28, 0);
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_decode_request(
	const uint8_t *packet, size_t packet_bytes, struct kwfex_asound_pcm_v1_request *request)
{
	uint32_t payload_bytes;
	uint16_t op;
	uint16_t flags;
	if (packet == NULL || request == NULL || packet_bytes < KWFEX_ASOUND_PCM_V1_REQUEST_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	if (packet[0] != KWFEX_ASOUND_PCM_V1_MAGIC_0 || packet[1] != KWFEX_ASOUND_PCM_V1_MAGIC_1 ||
		packet[2] != KWFEX_ASOUND_PCM_V1_MAGIC_2 || packet[3] != KWFEX_ASOUND_PCM_V1_MAGIC_3)
		return KWFEX_ASOUND_PCM_V1_LOCAL_MAGIC;
	if (kwfex_asound_pcm_v1_get_u16(packet + 4) != KWFEX_ASOUND_PCM_V1_VERSION)
		return KWFEX_ASOUND_PCM_V1_LOCAL_VERSION;
	if (kwfex_asound_pcm_v1_get_u16(packet + 6) != KWFEX_ASOUND_PCM_V1_REQUEST_BYTES ||
		kwfex_asound_pcm_v1_get_u32(packet + 28) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	op = kwfex_asound_pcm_v1_get_u16(packet + 8);
	flags = kwfex_asound_pcm_v1_get_u16(packet + 10);
	if (!kwfex_asound_pcm_v1_valid_op(op))
		return KWFEX_ASOUND_PCM_V1_LOCAL_OPERATION;
	if ((flags & (uint16_t)~(KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK |
		KWFEX_ASOUND_PCM_V1_OPEN_MMAP | KWFEX_ASOUND_PCM_V1_OPEN_ASYNC |
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT)) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_FLAGS;
	payload_bytes = kwfex_asound_pcm_v1_get_u32(packet + 24);
	if (payload_bytes > KWFEX_ASOUND_PCM_V1_MAX_PAYLOAD_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	if ((uint64_t)payload_bytes + KWFEX_ASOUND_PCM_V1_REQUEST_BYTES != packet_bytes)
		return KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH;
	request->op = op;
	request->flags = flags;
	request->request_id = kwfex_asound_pcm_v1_get_u32(packet + 12);
	request->handle = kwfex_asound_pcm_v1_get_u64(packet + 16);
	request->payload_bytes = payload_bytes;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_encode_response(
	uint8_t *out, size_t out_bytes, const struct kwfex_asound_pcm_v1_response *response)
{
	if (out == NULL || response == NULL || out_bytes < KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	if (!kwfex_asound_pcm_v1_valid_op(response->op))
		return KWFEX_ASOUND_PCM_V1_LOCAL_OPERATION;
	if (response->status > KWFEX_ASOUND_PCM_V1_STATUS_BACKEND_FAILURE)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	if (response->payload_bytes > KWFEX_ASOUND_PCM_V1_MAX_PAYLOAD_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	out[0] = KWFEX_ASOUND_PCM_V1_MAGIC_0;
	out[1] = KWFEX_ASOUND_PCM_V1_MAGIC_1;
	out[2] = KWFEX_ASOUND_PCM_V1_MAGIC_2;
	out[3] = KWFEX_ASOUND_PCM_V1_MAGIC_3;
	kwfex_asound_pcm_v1_put_u16(out + 4, KWFEX_ASOUND_PCM_V1_VERSION);
	kwfex_asound_pcm_v1_put_u16(out + 6, KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES);
	kwfex_asound_pcm_v1_put_u16(out + 8, response->op);
	kwfex_asound_pcm_v1_put_u16(out + 10, 0);
	kwfex_asound_pcm_v1_put_u32(out + 12, response->status);
	kwfex_asound_pcm_v1_put_u32(out + 16, response->request_id);
	kwfex_asound_pcm_v1_put_u64(out + 20, response->handle);
	kwfex_asound_pcm_v1_put_u64(out + 28, (uint64_t)response->result);
	kwfex_asound_pcm_v1_put_u32(out + 36, response->payload_bytes);
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_decode_response(
	const uint8_t *packet, size_t packet_bytes, struct kwfex_asound_pcm_v1_response *response)
{
	uint64_t raw_result;
	uint32_t payload_bytes;
	if (packet == NULL || response == NULL || packet_bytes < KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	if (packet[0] != KWFEX_ASOUND_PCM_V1_MAGIC_0 || packet[1] != KWFEX_ASOUND_PCM_V1_MAGIC_1 ||
		packet[2] != KWFEX_ASOUND_PCM_V1_MAGIC_2 || packet[3] != KWFEX_ASOUND_PCM_V1_MAGIC_3)
		return KWFEX_ASOUND_PCM_V1_LOCAL_MAGIC;
	if (kwfex_asound_pcm_v1_get_u16(packet + 4) != KWFEX_ASOUND_PCM_V1_VERSION)
		return KWFEX_ASOUND_PCM_V1_LOCAL_VERSION;
	if (kwfex_asound_pcm_v1_get_u16(packet + 6) != KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES ||
		kwfex_asound_pcm_v1_get_u16(packet + 10) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	if (!kwfex_asound_pcm_v1_valid_op(kwfex_asound_pcm_v1_get_u16(packet + 8)))
		return KWFEX_ASOUND_PCM_V1_LOCAL_OPERATION;
	if (kwfex_asound_pcm_v1_get_u32(packet + 12) > KWFEX_ASOUND_PCM_V1_STATUS_BACKEND_FAILURE)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	payload_bytes = kwfex_asound_pcm_v1_get_u32(packet + 36);
	if (payload_bytes > KWFEX_ASOUND_PCM_V1_MAX_PAYLOAD_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	if ((uint64_t)payload_bytes + KWFEX_ASOUND_PCM_V1_RESPONSE_BYTES != packet_bytes)
		return KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH;
	response->op = kwfex_asound_pcm_v1_get_u16(packet + 8);
	response->status = kwfex_asound_pcm_v1_get_u32(packet + 12);
	response->request_id = kwfex_asound_pcm_v1_get_u32(packet + 16);
	response->handle = kwfex_asound_pcm_v1_get_u64(packet + 20);
	raw_result = kwfex_asound_pcm_v1_get_u64(packet + 28);
	if (raw_result <= INT64_MAX)
		response->result = (int64_t)raw_result;
	else
		response->result = -1 - (int64_t)(UINT64_MAX - raw_result);
	response->payload_bytes = payload_bytes;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_validate_writei(
	const uint8_t *payload, size_t payload_bytes, uint32_t max_bytes,
	struct kwfex_asound_pcm_v1_writei *write_info)
{
	uint64_t expected;
	uint64_t address;
	uint32_t frames;
	uint16_t channels;
	uint16_t format;
	uint32_t declared_bytes;
	uint32_t sample_bytes;
	if (payload == NULL || write_info == NULL || payload_bytes < KWFEX_ASOUND_PCM_V1_WRITEI_FIXED_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	address = kwfex_asound_pcm_v1_get_u64(payload);
	frames = kwfex_asound_pcm_v1_get_u32(payload + 8);
	channels = kwfex_asound_pcm_v1_get_u16(payload + 12);
	format = kwfex_asound_pcm_v1_get_u16(payload + 14);
	declared_bytes = kwfex_asound_pcm_v1_get_u32(payload + 16);
	if (kwfex_asound_pcm_v1_get_u32(payload + 20) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	if (format == KWFEX_ASOUND_PCM_V1_FORMAT_S16_LE)
		sample_bytes = 2;
	else if (format == KWFEX_ASOUND_PCM_V1_FORMAT_FLOAT_LE)
		sample_bytes = 4;
	else
		return KWFEX_ASOUND_PCM_V1_LOCAL_FORMAT;
	if (channels == 0 || channels > 32)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	expected = (uint64_t)frames * channels * sample_bytes;
	if (expected > UINT32_MAX || expected > max_bytes || expected > KWFEX_ASOUND_PCM_V1_MAX_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	if (declared_bytes != expected ||
		(uint64_t)KWFEX_ASOUND_PCM_V1_WRITEI_FIXED_BYTES + declared_bytes != payload_bytes)
		return KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH;
	if (declared_bytes != 0 && (address == 0 || (uint64_t)declared_bytes > UINT64_MAX - address))
		return KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS;
	write_info->guest_buf_addr = address;
	write_info->frames = frames;
	write_info->channels = channels;
	write_info->format = format;
	write_info->byte_count = declared_bytes;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_validate_writen(
	const uint8_t *payload, size_t payload_bytes, uint32_t max_bytes,
	struct kwfex_asound_pcm_v1_writen *write_info)
{
	uint32_t frames;
	uint16_t channels;
	uint16_t format;
	uint16_t plane_count;
	uint32_t declared_bytes;
	uint32_t sample_bytes;
	uint64_t bytes_per_plane;
	uint64_t total_bytes;
	size_t descriptor_end;
	uint16_t plane;
	if (payload == NULL || write_info == NULL || payload_bytes < 16u)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	frames = kwfex_asound_pcm_v1_get_u32(payload);
	channels = kwfex_asound_pcm_v1_get_u16(payload + 4);
	format = kwfex_asound_pcm_v1_get_u16(payload + 6);
	plane_count = kwfex_asound_pcm_v1_get_u16(payload + 8);
	if (kwfex_asound_pcm_v1_get_u16(payload + 10) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	declared_bytes = kwfex_asound_pcm_v1_get_u32(payload + 12);
	if (format == KWFEX_ASOUND_PCM_V1_FORMAT_S16_LE)
		sample_bytes = 2;
	else if (format == KWFEX_ASOUND_PCM_V1_FORMAT_FLOAT_LE)
		sample_bytes = 4;
	else
		return KWFEX_ASOUND_PCM_V1_LOCAL_FORMAT;
	if (channels == 0 || channels > 32 || plane_count != channels)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	bytes_per_plane = (uint64_t)frames * sample_bytes;
	total_bytes = bytes_per_plane * plane_count;
	if (bytes_per_plane > UINT32_MAX || total_bytes > UINT32_MAX ||
		total_bytes > max_bytes || total_bytes > KWFEX_ASOUND_PCM_V1_MAX_BYTES)
		return KWFEX_ASOUND_PCM_V1_LOCAL_BOUNDS;
	if (declared_bytes != total_bytes ||
		(uint64_t)16u + (uint64_t)plane_count * 16u + declared_bytes != payload_bytes)
		return KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH;
	descriptor_end = 16u + (size_t)plane_count * 16u;
	for (plane = 0; plane < plane_count; ++plane) {
		const uint8_t *desc = payload + 16u + (size_t)plane * 16u;
		uint64_t address = kwfex_asound_pcm_v1_get_u64(desc);
		uint32_t plane_bytes = kwfex_asound_pcm_v1_get_u32(desc + 8);
		if (kwfex_asound_pcm_v1_get_u32(desc + 12) != 0)
			return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
		if (plane_bytes != bytes_per_plane)
			return KWFEX_ASOUND_PCM_V1_LOCAL_LENGTH;
		if (plane_bytes != 0 && (address == 0 || (uint64_t)plane_bytes > UINT64_MAX - address))
			return KWFEX_ASOUND_PCM_V1_LOCAL_ADDRESS;
	}
	if (descriptor_end > payload_bytes ||
		(size_t)declared_bytes > payload_bytes - descriptor_end)
		return KWFEX_ASOUND_PCM_V1_LOCAL_TRUNCATED;
	write_info->frames = frames;
	write_info->channels = channels;
	write_info->format = format;
	write_info->byte_count = declared_bytes;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_encode_poll_record(
	uint8_t out[KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES],
	const struct kwfex_asound_pcm_v1_poll_record *record)
{
	if (out == NULL || record == NULL || record->token == 0 ||
		((uint16_t)(record->events | record->revents) &
		(uint16_t)~(KWFEX_ASOUND_PCM_V1_POLL_IN | KWFEX_ASOUND_PCM_V1_POLL_OUT |
		KWFEX_ASOUND_PCM_V1_POLL_ERR | KWFEX_ASOUND_PCM_V1_POLL_HUP)) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	kwfex_asound_pcm_v1_put_u64(out, record->token);
	kwfex_asound_pcm_v1_put_u16(out + 8, record->events);
	kwfex_asound_pcm_v1_put_u16(out + 10, record->revents);
	kwfex_asound_pcm_v1_put_u32(out + 12, 0);
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_decode_poll_record(
	const uint8_t in[KWFEX_ASOUND_PCM_V1_POLL_RECORD_BYTES],
	struct kwfex_asound_pcm_v1_poll_record *record)
{
	if (in == NULL || record == NULL || kwfex_asound_pcm_v1_get_u32(in + 12) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	record->token = kwfex_asound_pcm_v1_get_u64(in);
	record->events = kwfex_asound_pcm_v1_get_u16(in + 8);
	record->revents = kwfex_asound_pcm_v1_get_u16(in + 10);
	if (record->token == 0 || ((uint16_t)(record->events | record->revents) &
		(uint16_t)~(KWFEX_ASOUND_PCM_V1_POLL_IN | KWFEX_ASOUND_PCM_V1_POLL_OUT |
		KWFEX_ASOUND_PCM_V1_POLL_ERR | KWFEX_ASOUND_PCM_V1_POLL_HUP)) != 0)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HEADER;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_make_handle(
	uint32_t slot_plus_one, uint32_t generation, uint64_t *handle)
{
	if (slot_plus_one == 0 || generation == 0 || handle == NULL)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HANDLE;
	*handle = ((uint64_t)generation << 32) | slot_plus_one;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API int kwfex_asound_pcm_v1_split_handle(
	uint64_t handle, uint32_t *slot_plus_one, uint32_t *generation)
{
	uint32_t slot = (uint32_t)handle;
	uint32_t gen = (uint32_t)(handle >> 32);
	if (handle == 0 || slot == 0 || gen == 0 || slot_plus_one == NULL || generation == NULL)
		return KWFEX_ASOUND_PCM_V1_LOCAL_HANDLE;
	*slot_plus_one = slot;
	*generation = gen;
	return KWFEX_ASOUND_PCM_V1_LOCAL_OK;
}

KWFEX_ASOUND_PCM_V1_API uint32_t kwfex_asound_pcm_v1_select_backend(
	uint32_t enabled, uint32_t available, uint32_t stream, uint32_t open_flags,
	uint32_t configuration_supported)
{
	if (enabled == 0 || available == 0 || stream != KWFEX_ASOUND_PCM_V1_STREAM_PLAYBACK ||
		configuration_supported == 0 ||
		(open_flags & KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT) == 0 ||
		(open_flags & (uint32_t)~(KWFEX_ASOUND_PCM_V1_OPEN_NONBLOCK |
		KWFEX_ASOUND_PCM_V1_OPEN_CONFIG_HINT)) != 0 ||
		(open_flags & (KWFEX_ASOUND_PCM_V1_OPEN_MMAP | KWFEX_ASOUND_PCM_V1_OPEN_ASYNC)) != 0)
		return KWFEX_ASOUND_PCM_V1_BACKEND_NATIVE;
	return KWFEX_ASOUND_PCM_V1_BACKEND_SERVICE;
}

#undef KWFEX_ASOUND_PCM_V1_API

#endif
