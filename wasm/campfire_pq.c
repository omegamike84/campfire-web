#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <oqs/oqs.h>
#include "monocypher.h"
#include "monocypher-ed25519.h"

#if defined(__EMSCRIPTEN__)
#include <emscripten/emscripten.h>
#define CF_EXPORT EMSCRIPTEN_KEEPALIVE
__attribute__((import_module("env"), import_name("cf_randombytes")))
extern void cf_host_randombytes(uint8_t *buf, size_t len);
#else
#define CF_EXPORT
extern void cf_host_randombytes(uint8_t *buf, size_t len);
#endif

static OQS_KEM *g_kem = NULL;
static OQS_SIG *g_sig = NULL;

static void cf_oqs_randombytes(uint8_t *random_array, size_t bytes_to_read) {
    if (random_array == NULL || bytes_to_read == 0) {
        return;
    }
    cf_host_randombytes(random_array, bytes_to_read);
}

static int cf_is_all_zero(const uint8_t *buf, size_t len) {
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= buf[i];
    }
    return acc == 0;
}

CF_EXPORT int cf_init(void) {
    if (g_kem != NULL && g_sig != NULL) {
        return 0;
    }
    OQS_init();
    OQS_randombytes_custom_algorithm(cf_oqs_randombytes);

    if (g_kem == NULL) {
        g_kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
        if (g_kem == NULL) {
            return -1;
        }
    }
    if (g_sig == NULL) {
        g_sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);
        if (g_sig == NULL) {
            OQS_KEM_free(g_kem);
            g_kem = NULL;
            OQS_SIG_free(g_sig);
            g_sig = NULL;
            return -2;
        }
    }
    if (g_kem->length_public_key != 1184 ||
        g_kem->length_secret_key != 2400 ||
        g_kem->length_ciphertext != 1088 ||
        g_kem->length_shared_secret != 32) {
        OQS_KEM_free(g_kem);
        g_kem = NULL;
        OQS_SIG_free(g_sig);
        g_sig = NULL;
        return -3;
    }
    if (g_sig->length_public_key != 1952 ||
        g_sig->length_secret_key != 4032 ||
        g_sig->length_signature != 3309) {
        OQS_KEM_free(g_kem);
        g_kem = NULL;
        OQS_SIG_free(g_sig);
        g_sig = NULL;
        return -4;
    }
    return 0;
}

CF_EXPORT void *cf_alloc(size_t size) {
    if (size == 0) {
        return NULL;
    }
    return malloc(size);
}

CF_EXPORT void cf_free(void *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}

CF_EXPORT void cf_wipe_and_free(void *ptr, size_t size) {
    if (ptr == NULL) {
        return;
    }
    if (size > 0) {
        crypto_wipe(ptr, size);
    }
    free(ptr);
}

CF_EXPORT int cf_mlkem768_keypair(uint8_t *pub_out, uint8_t *priv_out) {
    if (pub_out == NULL || priv_out == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    return OQS_KEM_keypair(g_kem, pub_out, priv_out) == OQS_SUCCESS ? 0 : -3;
}

CF_EXPORT int cf_mlkem768_encaps(
    uint8_t *ct_out,
    uint8_t *ss_out,
    const uint8_t *pub_in
) {
    if (ct_out == NULL || ss_out == NULL || pub_in == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    return OQS_KEM_encaps(g_kem, ct_out, ss_out, pub_in) == OQS_SUCCESS ? 0 : -3;
}

CF_EXPORT int cf_mlkem768_decaps(
    uint8_t *ss_out,
    const uint8_t *ct_in,
    const uint8_t *priv_in
) {
    if (ss_out == NULL || ct_in == NULL || priv_in == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    return OQS_KEM_decaps(g_kem, ss_out, ct_in, priv_in) == OQS_SUCCESS ? 0 : -3;
}

CF_EXPORT int cf_x25519_pubkey(uint8_t *pub_out, const uint8_t *priv_in) {
    if (pub_out == NULL || priv_in == NULL) {
        return -1;
    }
    crypto_x25519_public_key(pub_out, priv_in);
    return cf_is_all_zero(pub_out, 32) ? -2 : 0;
}

CF_EXPORT int cf_x25519_dh(
    uint8_t *ss_out,
    const uint8_t *priv_in,
    const uint8_t *peer_pub_in
) {
    if (ss_out == NULL || priv_in == NULL || peer_pub_in == NULL) {
        return -1;
    }
    crypto_x25519(ss_out, priv_in, peer_pub_in);
    if (cf_is_all_zero(ss_out, 32)) {
        crypto_wipe(ss_out, 32);
        return -2;
    }
    return 0;
}

CF_EXPORT int cf_mldsa65_keypair(uint8_t *pub_out, uint8_t *priv_out) {
    if (pub_out == NULL || priv_out == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    return OQS_SIG_keypair(g_sig, pub_out, priv_out) == OQS_SUCCESS ? 0 : -3;
}

CF_EXPORT int cf_mldsa65_sign(
    uint8_t *sig_out,
    size_t *sig_len_out,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *priv_in
) {
    if (sig_len_out != NULL) {
        *sig_len_out = 0;
    }
    if (sig_out == NULL || sig_len_out == NULL || priv_in == NULL) {
        return -1;
    }
    if (msg_len > 0 && msg == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    size_t actual_len = 0;
    const uint8_t empty = 0;
    const uint8_t *msg_ptr = (msg_len == 0) ? &empty : msg;
    if (OQS_SIG_sign(g_sig, sig_out, &actual_len, msg_ptr, msg_len, priv_in) != OQS_SUCCESS) {
        crypto_wipe(sig_out, 3309);
        *sig_len_out = 0;
        return -3;
    }
    if (actual_len != 3309) {
        crypto_wipe(sig_out, 3309);
        *sig_len_out = 0;
        return -4;
    }
    *sig_len_out = actual_len;
    return 0;
}

CF_EXPORT int cf_mldsa65_verify(
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *sig_in,
    size_t sig_len,
    const uint8_t *pub_in
) {
    if (sig_in == NULL || pub_in == NULL || sig_len != 3309) {
        return -1;
    }
    if (msg_len > 0 && msg == NULL) {
        return -1;
    }
    if (cf_init() != 0) {
        return -2;
    }
    const uint8_t empty = 0;
    const uint8_t *msg_ptr = (msg_len == 0) ? &empty : msg;
    return OQS_SIG_verify(g_sig, msg_ptr, msg_len, sig_in, sig_len, pub_in) == OQS_SUCCESS ? 0 : -3;
}

CF_EXPORT int cf_ed25519_pubkey(uint8_t *pub_out, const uint8_t *seed_in) {
    if (pub_out == NULL || seed_in == NULL) {
        return -1;
    }
    uint8_t seed_copy[32];
    uint8_t expanded_sk[64];
    memcpy(seed_copy, seed_in, 32);
    crypto_ed25519_key_pair(expanded_sk, pub_out, seed_copy);
    crypto_wipe(expanded_sk, sizeof(expanded_sk));
    crypto_wipe(seed_copy, sizeof(seed_copy));
    return 0;
}

CF_EXPORT int cf_ed25519_sign(
    uint8_t *sig_out,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *seed_in
) {
    if (sig_out == NULL || seed_in == NULL) {
        return -1;
    }
    if (msg_len > 0 && msg == NULL) {
        return -1;
    }
    uint8_t seed_copy[32];
    uint8_t expanded_sk[64];
    uint8_t pub_tmp[32];
    memcpy(seed_copy, seed_in, 32);
    crypto_ed25519_key_pair(expanded_sk, pub_tmp, seed_copy);
    const uint8_t empty = 0;
    const uint8_t *msg_ptr = (msg_len == 0) ? &empty : msg;
    crypto_ed25519_sign(sig_out, expanded_sk, msg_ptr, msg_len);
    crypto_wipe(expanded_sk, sizeof(expanded_sk));
    crypto_wipe(pub_tmp, sizeof(pub_tmp));
    crypto_wipe(seed_copy, sizeof(seed_copy));
    return 0;
}

CF_EXPORT int cf_ed25519_verify(
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *sig_in,
    const uint8_t *pub_in
) {
    if (sig_in == NULL || pub_in == NULL) {
        return -1;
    }
    if (msg_len > 0 && msg == NULL) {
        return -1;
    }
    const uint8_t empty = 0;
    const uint8_t *msg_ptr = (msg_len == 0) ? &empty : msg;
    return crypto_ed25519_check(sig_in, pub_in, msg_ptr, msg_len) == 0 ? 0 : -2;
}

CF_EXPORT int cf_argon2id(
    const uint8_t *password,
    uint32_t password_len,
    const uint8_t *salt,
    uint32_t salt_len,
    uint32_t memory_kib,
    uint32_t time_cost,
    uint32_t parallelism,
    uint8_t *out,
    uint32_t out_len
) {
    if (out == NULL || salt == NULL || salt_len != 16 || out_len != 32) {
        return -1;
    }
    if (password_len > 0 && password == NULL) {
        return -1;
    }
    if (memory_kib < 65536 || memory_kib > 245760) {
        return -2;
    }
    if (time_cost < 3 || time_cost > 20) {
        return -3;
    }
    if (parallelism < 1 || parallelism > 16) {
        return -4;
    }
    size_t work_bytes = (size_t)memory_kib * 1024U;
    void *work_area = malloc(work_bytes);
    if (work_area == NULL) {
        return -5;
    }

    crypto_argon2_config config;
    config.algorithm = CRYPTO_ARGON2_ID;
    config.nb_blocks = memory_kib;
    config.nb_passes = time_cost;
    config.nb_lanes = parallelism;

    uint8_t empty = 0;
    crypto_argon2_inputs inputs;
    inputs.pass = (password_len == 0) ? &empty : password;
    inputs.pass_size = password_len;
    inputs.salt = salt;
    inputs.salt_size = salt_len;

    crypto_argon2_extras extras = crypto_argon2_no_extras;

    crypto_argon2(out, out_len, work_area, config, inputs, extras);
    crypto_wipe(work_area, work_bytes);
    free(work_area);
    return 0;
}
