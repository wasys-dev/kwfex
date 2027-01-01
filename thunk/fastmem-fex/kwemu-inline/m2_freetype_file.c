/* SPDX-License-Identifier: MIT */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <ft2build.h>
#include FT_FREETYPE_H
#include FT_ERRORS_H
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define M2_FT_FILE_MAX_BYTES UINT32_C(1048576)

/* This internal open copies the bytes into the private font snapshot before
 * returning. It never retains the caller's buffer. */
extern FT_Error m2_ft_open_snapshot(FT_Library library, const FT_Byte *bytes,
				    FT_Long length, FT_Long face_index,
				    FT_Face *face);
#ifdef M2_FT_STREAM
/* On success the face owns bytes; on failure the caller still owns them. */
extern __attribute__((visibility("hidden"))) FT_Error
m2_ft_attach_file_stream(FT_Face face, FT_Byte *bytes, FT_Long length);
#endif

FT_Error FT_New_Face(FT_Library library, const char *path, FT_Long face_index,
		     FT_Face *face)
{
	if (!face)
		return FT_Err_Invalid_Argument;
	*face = NULL;
	if (!library)
		return FT_Err_Invalid_Library_Handle;
	if (!path || !*path || face_index < 0 || face_index > 0xffffL)
		return FT_Err_Invalid_Argument;

	int fd;
	do {
		fd = open(path, O_RDONLY | O_CLOEXEC);
	} while (fd < 0 && errno == EINTR);
	if (fd < 0)
		return FT_Err_Cannot_Open_Resource;

	struct stat st;
	int stat_rc;
	do {
		stat_rc = fstat(fd, &st);
	} while (stat_rc < 0 && errno == EINTR);
	if (stat_rc < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
	    (uintmax_t)st.st_size > M2_FT_FILE_MAX_BYTES) {
		(void)close(fd);
		return FT_Err_Cannot_Open_Resource;
	}
	const size_t length = (size_t)st.st_size;
	FT_Byte *bytes = malloc(length);
	if (!bytes) {
		(void)close(fd);
		return FT_Err_Out_Of_Memory;
	}
	size_t used = 0;
	while (used < length) {
		const ssize_t n = read(fd, bytes + used, length - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			(void)close(fd);
			free(bytes);
			return FT_Err_Cannot_Open_Resource;
		}
		used += (size_t)n;
	}
	/* On Linux close must not be retried after EINTR. */
	(void)close(fd);

	FT_Face opened = NULL;
	FT_Error error = m2_ft_open_snapshot(library, bytes, (FT_Long)length,
					    face_index, &opened);
#ifdef M2_FT_STREAM
	if (!error) {
		error = m2_ft_attach_file_stream(opened, bytes, (FT_Long)length);
		if (!error) {
			*face = opened;
			return 0;
		}
		(void)FT_Done_Face(opened);
	}
	free(bytes);
#else
	free(bytes);
	if (!error)
		*face = opened;
#endif
	return error;
}
