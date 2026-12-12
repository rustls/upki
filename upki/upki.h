#ifndef UPKI_H
#define UPKI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define UPKI_VERSION_MAJOR 1
#define UPKI_VERSION_MINOR 0
#define UPKI_VERSION_PATCH 5

/* Header version as 0xMMmmpp00 (major, minor, patch, reserved). */
#define UPKI_VERSION_NUMBER 0x01000500u

/**
 * Result type for upki C API functions.
 *
 * Values 0-15 indicate success (with specific status information).
 * Values 16 and above indicate errors.
 */
typedef enum upki_result {
  /**
   * Operation succeeded.
   */
  UPKI_OK = 0,
  /**
   * The certificate is not covered by the revocation data.
   */
  UPKI_REVOCATION_NOT_COVERED = 1,
  /**
   * The certificate has been revoked.
   */
  UPKI_REVOCATION_REVOKED = 2,
  /**
   * The certificate is not revoked.
   */
  UPKI_REVOCATION_NOT_REVOKED = 3,
  /**
   * A null pointer was passed where a valid pointer was required.
   */
  UPKI_ERR_NULL_POINTER = 16,
  /**
   * The config path is not valid UTF-8.
   */
  UPKI_ERR_CONFIG_PATH = 17,
  /**
   * An unknown error variant was added to the library.
   */
  UPKI_ERR_UNKNOWN = 18,
  /**
   * An unexpected panic occurred in the library.
   */
  UPKI_ERR_PANICKED = 19,
  /**
   * Failed to decode configuration file.
   */
  UPKI_ERR_CONFIG_DECODE = 32,
  /**
   * Failed to read configuration file.
   */
  UPKI_ERR_CONFIG_READ = 33,
  /**
   * No cache directory could be found.
   */
  UPKI_ERR_NO_CACHE_DIR = 34,
  /**
   * No configuration directory could be found.
   */
  UPKI_ERR_NO_CONFIG_DIR = 35,
  /**
   * The user's home directory could not be determined.
   */
  UPKI_ERR_NO_HOME_DIR = 36,
  /**
   * Failed to decode a file.
   */
  UPKI_ERR_REVOCATION_FILE_DECODE = 64,
  /**
   * Failed to read a file.
   */
  UPKI_ERR_REVOCATION_FILE_READ = 65,
  /**
   * Invalid base64 encoding.
   */
  UPKI_ERR_REVOCATION_INVALID_BASE64 = 66,
  /**
   * The end-entity certificate was invalid.
   */
  UPKI_ERR_REVOCATION_INVALID_END_ENTITY_CERT = 67,
  /**
   * An intermediate certificate was invalid.
   */
  UPKI_ERR_REVOCATION_INVALID_INTERMEDIATE_CERT = 68,
  /**
   * A base64-decoded value did not have the expected length.
   */
  UPKI_ERR_REVOCATION_INVALID_LENGTH = 69,
  /**
   * Invalid SCT encoding.
   */
  UPKI_ERR_REVOCATION_INVALID_SCT_ENCODING = 70,
  /**
   * An SCT in the end-entity certificate could not be parsed.
   */
  UPKI_ERR_REVOCATION_INVALID_SCT_IN_CERT = 71,
  /**
   * A timestamp could not be parsed.
   */
  UPKI_ERR_REVOCATION_INVALID_TIMESTAMP = 72,
  /**
   * No issuer found for the end-entity certificate.
   */
  UPKI_ERR_REVOCATION_NO_ISSUER = 73,
  /**
   * Certificate chain must contain at least 2 certificates.
   */
  UPKI_ERR_REVOCATION_TOO_FEW_CERTS = 74,
  /**
   * Failed to decode the index file.
   */
  UPKI_ERR_REVOCATION_INDEX_DECODE = 75,
  /**
   * No revocation data is present in the cache.
   */
  UPKI_ERR_REVOCATION_NO_DATA = 76,
  /**
   * No SCTs were found in the end-entity certificate.
   */
  UPKI_ERR_REVOCATION_NO_SCTS = 77,
  /**
   * Failed to decode an intermediates file.
   */
  UPKI_ERR_INTERMEDIATES_FILE_DECODE = 96,
  /**
   * Failed to read an intermediates file or directory.
   */
  UPKI_ERR_INTERMEDIATES_FILE_READ = 97,
  /**
   * No intermediates are present in the cache.
   */
  UPKI_ERR_INTERMEDIATES_NO_DATA = 98,
} upki_result;

/**
 * Opaque type representing a `upki::Config`.
 */
typedef struct upki_config upki_config;

/**
 * Opaque type holding a collection of intermediate certificates.
 *
 * This is immutable once created, so it may be read from several threads at once.
 */
typedef struct upki_intermediates upki_intermediates;

/**
 * A DER-encoded certificate.
 */
typedef struct upki_certificate_der {
  /**
   * Pointer to the DER-encoded certificate data.
   */
  const uint8_t *data;
  /**
   * Length of the certificate data in bytes.
   */
  uintptr_t len;
} upki_certificate_der;

/**
 * Check the revocation status of the end-entity certificate.
 *
 * `certificates[0]` must be the end-entity certificate. The `certificates`
 * array must include its issuer's certificate.
 *
 * This function does not build or validate a certificate path. It does not
 * verify certificate signatures or check peer identity, validity periods,
 * name constraints, or key usage.
 *
 * Before calling this function, the caller must independently validate the
 * path to a trust anchor in accordance with RFC 5280 and perform any required
 * peer identity checks. Without successful validation, the caller must not
 * use any result, including `UPKI_REVOCATION_NOT_REVOKED`, to accept a
 * connection.
 *
 * Returns a `upki_result` indicating the revocation status or an error.
 *
 * # Safety
 *
 * - `config` must be a valid pointer returned by `upki_config_new`.
 * - `certificates` must point to `certificates_len` `upki_certificate_der` values.
 * - Each `upki_certificate_der` must have a valid `data` pointer to `len` bytes.
 */
enum upki_result upki_check_revocation(const struct upki_config *config,
                                       const struct upki_certificate_der *certificates,
                                       uintptr_t certificates_len);

/**
 * Create a new `upki_config` by loading it from the file at `path`.
 *
 * If `path` is `NULL`, the file is found by searching for a configuration
 * file in a series of places (depending on the platform.) This is
 * exposed by the `upki` command-line tool: run `upki show-config-path`
 * so see where the current configuration file is being found.
 *
 * On success, writes the config pointer to `out` and returns `UPKI_OK`.
 * The caller is responsible for freeing the config with `upki_config_free`.
 *
 * # Safety
 *
 * - `out` must be a pointer to writable, properly-aligned storage for a pointer.
 *   Returns `UPKI_ERR_NULL_POINTER` if `out` is `NULL`.
 * - `path` must be a valid pointer to a null-terminated UTF-8 string, or `NULL`.
 */
enum upki_result upki_config_new(const char *path, struct upki_config **out);

/**
 * Free a `upki_config` created by `upki_config_new`.
 *
 * # Safety
 *
 * `config` must be a valid pointer returned by `upki_config_new`,
 * or null (in which case this is a no-op).
 */
void upki_config_free(struct upki_config *config);

/**
 * Load the intermediate certificates from the local cache described by `config`.
 *
 * These certificates are **not** trusted: they are only useful as additional candidates
 * when building a path from an end-entity certificate to a trust anchor.
 *
 * On success, writes the collection pointer to `out` and returns `UPKI_OK`.
 * The caller is responsible for freeing the collection with `upki_intermediates_free`.
 *
 * If intermediate preloading is not enabled in the configuration, this succeeds and
 * the collection is empty.  If it is enabled, but the cache has not been populated,
 * this returns `UPKI_ERR_INTERMEDIATES_NO_DATA`.
 *
 * # Safety
 *
 * - `config` must be a valid pointer returned by `upki_config_new`.
 * - `out` must be a pointer to writable, properly-aligned storage for a pointer.
 *
 * Returns `UPKI_ERR_NULL_POINTER` if either is `NULL`.
 */
enum upki_result upki_intermediates_load(const struct upki_config *config,
                                         struct upki_intermediates **out);

/**
 * Return the number of certificates in `intermediates`.
 *
 * # Safety
 *
 * `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
 * or null (in which case this returns zero).
 */
uintptr_t upki_intermediates_len(const struct upki_intermediates *intermediates);

/**
 * Borrow the certificate at `index` in `intermediates`.
 *
 * Valid values of `index` are zero up to (but not including) the value returned by
 * `upki_intermediates_len`.  For any other `index`, the returned `data` is `NULL` and
 * `len` is zero.
 *
 * The returned `data` points into `intermediates`: it must not be freed, and must not
 * be used after `upki_intermediates_free` is called on `intermediates`.
 *
 * # Safety
 *
 * `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
 * or null (in which case the returned `data` is `NULL` and `len` is zero).
 */
struct upki_certificate_der upki_intermediates_get(const struct upki_intermediates *intermediates,
                                                   uintptr_t index);

/**
 * Free a `upki_intermediates` created by `upki_intermediates_load`.
 *
 * # Safety
 *
 * `intermediates` must be a valid pointer returned by `upki_intermediates_load`,
 * or null (in which case this is a no-op).
 */
void upki_intermediates_free(struct upki_intermediates *intermediates);

#endif  /* UPKI_H */
