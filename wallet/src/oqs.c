// A single WebAssembly instance is used for one operation in one worker.
// The worker clears the entire linear memory on both success and failure.
#include <oqs/oqs.h>
#include <oqs/sha3.h>
#include <string.h>

__attribute__((import_module("wallet"), import_name("random")))
extern void browser_random(uint8_t *out, size_t length);

static OQS_SIG *alg;
static uint8_t *pk, *sk, *sig;
static OQS_SHA3_shake256_inc_ctx stream;
static uint8_t input[128];

__attribute__((export_name("input")))
uint8_t *wallet_input(void) {
    return input;
}

static void keygen_bytes(uint8_t *out, size_t length) {
    OQS_SHA3_shake256_inc_squeeze(out, length, &stream);
}

// Recreate the key-generation randomness from the portable 48-byte seed.
// This stream is never used for signing. liboqs's RNG callback is confined
// to this fresh, single-threaded module. It cannot change the node's RNG.
__attribute__((export_name("derive")))
uint8_t *derive(size_t pk_len, size_t sig_len) {
    static const uint8_t label[] = "BFT/wallet/keygen/liboqs-0.17.0/v1";
    const char *name = (const char *)input + 48;
    if (alg || input[sizeof(input) - 1] != 0) return NULL;
    alg = OQS_SIG_new(name);
    if (!alg || alg->length_public_key != pk_len || alg->length_signature != sig_len) return NULL;
    pk = OQS_MEM_malloc(pk_len);
    sk = OQS_MEM_malloc(alg->length_secret_key);
    sig = OQS_MEM_malloc(sig_len);
    if (!pk || !sk || !sig) return NULL;

    OQS_SHA3_shake256_inc_init(&stream);
    OQS_SHA3_shake256_inc_absorb(&stream, label, sizeof(label));
    OQS_SHA3_shake256_inc_absorb(&stream, (const uint8_t *)name, strlen(name) + 1);
    OQS_SHA3_shake256_inc_absorb(&stream, input, 48);
    OQS_SHA3_shake256_inc_finalize(&stream);
    OQS_randombytes_custom_algorithm(keygen_bytes);
    OQS_STATUS status = OQS_SIG_keypair(alg, pk, sk);
    OQS_randombytes_custom_algorithm(browser_random);
    OQS_SHA3_shake256_inc_ctx_release(&stream);
    OQS_MEM_cleanse(input, sizeof(input));
    return status == OQS_SUCCESS ? pk : NULL;
}

__attribute__((export_name("sign")))
uint8_t *wallet_sign(size_t length) {
    size_t written = 0;
    if (!alg || !length || length > sizeof(input) ||
        OQS_SIG_sign(alg, sig, &written, input, length, sk) != OQS_SUCCESS ||
        written != alg->length_signature ||
        OQS_SIG_verify(alg, input, length, sig, written, pk) != OQS_SUCCESS) return NULL;
    return sig;
}
