/************************************************************\
 * Copyright 2025 Lawrence Livermore National Security, LLC
 * (c.f. AUTHORS, NOTICE.LLNS, COPYING)
 *
 * This file is part of the Flux resource manager framework.
 * For details, see https://github.com/flux-framework.
 *
 * SPDX-License-Identifier: LGPL-3.0
\************************************************************/

/* A resourcecount is a wrapper struct containing one of a simple
 * integer, an RFC14 range, or an RFC22 idset.
 */


#ifndef FLUX_RESOURCECOUNT_H
#define FLUX_RESOURCECOUNT_H

#include <stdbool.h>
#include <jansson.h>
#include <flux/idset.h>

#define RESOURCECOUNT_INVALID_VALUE    IDSET_INVALID_ID
#define RESOURCECOUNT_MAX              (IDSET_INVALID_ID - 1)

enum resourcecount_flags {
    RESOURCECOUNT_FLAG_BRACKETS =
        IDSET_FLAG_BRACKETS,  // encode non-singleton resourcecount with brackets
    RESOURCECOUNT_FLAG_SHORT =
        IDSET_FLAG_RANGE,  // encode resourcecount in shortened form, if applicable:
                           // idset with ranges ("2,3,4,8" -> "2-4,8")
                           // range with defaults omitted ("1-5:1:+" -> "1-5")
};

/* Create a resourcecount from a json object.
 * Returns resourcecount on success, or NULL on failure with error->text set.
 */
struct resourcecount *resourcecount_create (json_t *json_count, json_error_t *error);

/* Destroy a resourcecount.
 */
void resourcecount_destroy (struct resourcecount *count);

/* Decode string 's' to a resourcecount.
 * Returns resourcecount on success, or NULL on failure with errno set.
 */
struct resourcecount *resourcecount_decode (const char *s);

/* Encode 'resourcecount' to a string, which the caller must free.
 * 'flags' may include RESOURCECOUNT_FLAG_BRACKETS or RESOURCECOUNT_FLAG_SHORT.
 * Returns string on success, or NULL on failure with errno set.
 */
char *resourcecount_encode (const struct resourcecount *count, int flags);

/* Return the first valid value in count.
 * Returns RESOURCECOUNT_INVALID_VALUE if count is NULL.
 * Leaves internal cursor equal to the returned value.
 */
unsigned int resourcecount_first (struct resourcecount *count);

/* Return the next valid value in count.
 * Returns RESOURCECOUNT_INVALID_VALUE if last valid value already reached,
 * or if count is NULL or a simple integer (as there is no "next" value).
 * Leaves internal cursor equal to the returned value.
 */
unsigned int resourcecount_next (struct resourcecount *count);

/* Return the largest valid value in the count less than or equal to bound.
 * Returns RESOURCECOUNT_INVALID_VALUE if the count is NULL or if bound is
 * less than the first valid value.
 * Leaves internal cursor equal to the returned value.
 */
unsigned int resourcecount_bounded_last (struct resourcecount *count,
                                         unsigned int bound);

/* Return the largest valid value in the count.
 * Returns RESOURCECOUNT_INVALID_VALUE if the count is NULL.
 * Leaves internal cursor equal to the returned value.
 * N.B. if isrange, this value can be less than max.
 */
unsigned int resourcecount_last (struct resourcecount *count);

/* Returns true if count is a simple integer.
 * Returns false otherwise, or if count is NULL.
 */
bool resourcecount_is_integer (const struct resourcecount *count);

/* Returns true if count is an unbounded range.
 * Returns false otherwise, or if count is NULL.
 */
bool resourcecount_is_unbounded (const struct resourcecount *count);

#endif /* !FLUX_RESOURCECOUNT_H */

/*
 * vi:tabstop=4 shiftwidth=4 expandtab
 */
