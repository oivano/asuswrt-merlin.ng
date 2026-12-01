/*
 * Copyright 2017-2023 The OpenSSL Project Authors. All Rights Reserved.
 *
 * Licensed under the OpenSSL license (the "License").  You may not use
 * this file except in compliance with the License.  You can obtain a copy
 * in the file LICENSE in the source distribution or at
 * https://www.openssl.org/source/license.html
 */

#include <string.h>
#include <openssl/bio.h>
#include <openssl/pem.h>

#include "testutil.h"
#include "internal/nelem.h"

typedef struct {
    const char *raw;
    const char *encoded;
} TESTDATA;

static TESTDATA b64_pem_data[] = {
    { "hello world",
      "aGVsbG8gd29ybGQ=" },
    { "a very ooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooooong input",
      "YSB2ZXJ5IG9vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb29uZyBpbnB1dA==" }
};

static const char *pemtype = "PEMTESTDATA";
static const char *certfile;

static int test_b64(int idx)
{
    BIO *b = BIO_new(BIO_s_mem());
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    int ret = 0;
    const char *raw = b64_pem_data[idx].raw;
    const char *encoded = b64_pem_data[idx].encoded;

    if (!TEST_ptr(b)
        || !TEST_true(BIO_printf(b, "-----BEGIN %s-----\n", pemtype))
        || !TEST_true(BIO_printf(b, "%s\n", encoded))
        || !TEST_true(BIO_printf(b, "-----END %s-----\n", pemtype))
        || !TEST_true(PEM_read_bio_ex(b, &name, &header, &data, &len,
                                      PEM_FLAG_ONLY_B64)))
        goto err;
    if (!TEST_int_eq(memcmp(pemtype, name, strlen(pemtype)), 0)
        || !TEST_int_eq(len, strlen(raw))
        || !TEST_int_eq(memcmp(data, raw, strlen(raw)), 0))
        goto err;
    ret = 1;
 err:
    BIO_free(b);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    return ret;
}

static int test_invalid(void)
{
    BIO *b = BIO_new(BIO_s_mem());
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    const char *encoded = b64_pem_data[0].encoded;

    if (!TEST_ptr(b)
        || !TEST_true(BIO_printf(b, "-----BEGIN %s-----\n", pemtype))
        || !TEST_true(BIO_printf(b, "%c%s\n", '\t', encoded))
        || !TEST_true(BIO_printf(b, "-----END %s-----\n", pemtype))
        /* Expected to fail due to non-base64 character */
        || TEST_true(PEM_read_bio_ex(b, &name, &header, &data, &len,
                                     PEM_FLAG_ONLY_B64))) {
        BIO_free(b);
        return 0;
    }
    BIO_free(b);
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    return 1;
}

static int test_empty_payload(void)
{
    BIO *b;
    static char *emptypay =
        "-----BEGIN CERTIFICATE-----\n"
        "-\n" /* Base64 EOF character */
        "-----END CERTIFICATE-----";
    char *name = NULL, *header = NULL;
    unsigned char *data = NULL;
    long len;
    int ret = 0;

    b = BIO_new_mem_buf(emptypay, strlen(emptypay));
    if (!TEST_ptr(b))
        return 0;

    /* Expected to fail because the payload is empty */
    if (!TEST_false(PEM_read_bio_ex(b, &name, &header, &data, &len, 0)))
        goto err;

    ret = 1;
 err:
    OPENSSL_free(name);
    OPENSSL_free(header);
    OPENSSL_free(data);
    BIO_free(b);
    return ret;
}

/* CVE-2026-107493: a failed append must preserve caller-owned entries. */
static int test_x509_info_append(int idx)
{
    static const char badcert[] = "-----BEGIN CERTIFICATE-----\n"
                                  "MAA=\n"
                                  "-----END CERTIFICATE-----\n";
    static const char badcrl[] = "-----BEGIN X509 CRL-----\n"
                                 "MAA=\n"
                                 "-----END X509 CRL-----\n";
    BIO *in = NULL, *mem = NULL;
    X509 *cert = NULL;
    X509_INFO *original = NULL;
    STACK_OF(X509_INFO) *sk = NULL, *result;
    int existing = idx / 4, populated = existing == 2, mode = idx % 4;
    int ok = 0;

    if (!TEST_ptr(in = BIO_new_file(certfile, "r"))
            || !TEST_ptr(cert = PEM_read_bio_X509(in, NULL, NULL, NULL))
            || !TEST_ptr(mem = BIO_new(BIO_s_mem())))
        goto end;
    if (existing && !TEST_ptr(sk = sk_X509_INFO_new_null()))
        goto end;

    if (populated) {
        if (!TEST_ptr(original = X509_INFO_new())
                || !TEST_ptr(original->x509 = X509_dup(cert)))
            goto end;
        if (!TEST_int_gt(sk_X509_INFO_push(sk, original), 0))
            goto end;
        original = NULL; /* owned by sk */
    }

    /* Two certificates force the first new entry onto the stack. */
    if (mode != 0
            && (!TEST_true(PEM_write_bio_X509(mem, cert))
                || !TEST_true(PEM_write_bio_X509(mem, cert))))
        goto end;
    if (mode != 2
            && !TEST_int_gt(BIO_puts(mem, mode == 3 ? badcrl : badcert), 0))
        goto end;

    result = PEM_X509_INFO_read_bio(mem, sk, NULL, NULL);
    if (mode == 2) {
        if (!existing)
            sk = result;
        if (!TEST_ptr(result)
                || !TEST_ptr_eq(result, sk)
                || !TEST_int_eq(sk_X509_INFO_num(sk), populated + 2)
                || !TEST_int_eq(X509_cmp(
                    sk_X509_INFO_value(sk, populated)->x509, cert), 0)
                || !TEST_int_eq(X509_cmp(
                    sk_X509_INFO_value(sk, populated + 1)->x509, cert), 0))
            goto end;
    } else if (!TEST_ptr_null(result)
               || (existing
                   && !TEST_int_eq(sk_X509_INFO_num(sk), populated))) {
        goto end;
    }
    if (populated
            && !TEST_int_eq(X509_cmp(sk_X509_INFO_value(sk, 0)->x509, cert), 0))
        goto end;
    ok = 1;
 end:
    X509_INFO_free(original);
    sk_X509_INFO_pop_free(sk, X509_INFO_free);
    X509_free(cert);
    BIO_free(in);
    BIO_free(mem);
    return ok;
}

int setup_tests(void)
{
    if (!TEST_ptr(certfile = test_get_argument(0)))
        return 0;
    ADD_ALL_TESTS(test_b64, OSSL_NELEM(b64_pem_data));
    ADD_TEST(test_invalid);
    ADD_TEST(test_empty_payload);
    ADD_ALL_TESTS(test_x509_info_append, 12);
    return 1;
}
