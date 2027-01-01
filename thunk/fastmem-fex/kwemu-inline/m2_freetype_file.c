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

/* Serialized with the FreeType lifecycle. A distinct allocation is retained
 * for each face, including repeated opens of the same path. */
struct m2_ft_file_face {
	FT_Face face;
	struct m2_ft_file_face *next;
	FT_Byte bytes[];
};

static struct m2_ft_file_face *file_faces;

/* Called by the face owner after a successful Done_Face. The face is used
 * only as an identity and is never dereferenced here. */
void m2_ft_file_release(FT_Face face)
{
	struct m2_ft_file_face **link = &file_faces;
	while (*link && (*link)->face != face)
		link = &(*link)->next;
	if (*link) {
		struct m2_ft_file_face *entry = *link;
		*link = entry->next;
		free(entry);
	}
}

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
	struct m2_ft_file_face *entry = malloc(sizeof(*entry) + length);
	if (!entry) {
		(void)close(fd);
		return FT_Err_Out_Of_Memory;
	}
	size_t used = 0;
	while (used < length) {
		const ssize_t n = read(fd, entry->bytes + used, length - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			(void)close(fd);
			free(entry);
			return FT_Err_Cannot_Open_Resource;
		}
		used += (size_t)n;
	}
	/* On Linux close must not be retried after EINTR. */
	(void)close(fd);

	entry->face = NULL;
	FT_Error error = FT_New_Memory_Face(library, entry->bytes, (FT_Long)length,
					   face_index, &entry->face);
	if (error) {
		free(entry);
		return error;
	}
	entry->next = file_faces;
	file_faces = entry;
	*face = entry->face;
	return 0;
}
