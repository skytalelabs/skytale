/*
 * Encryption proof. Compile it yourself with the audit build script.
 *
 * Every function that touches your data or your keys is here or in two
 * open files beside it; this file calls nothing closed:
 *
 *   ct_encode(Ciphertext, out_len)     -- ct_transport.cpp; no plaintext, no secretKey
 *   ct_decode(bytes, cc, publicKey)    -- ct_transport.cpp; no secretKey
 *   ek_encode(PublicContext)           -- crypto_pack.cpp; no secretKey (check the struct)
 *   get_rotation_indices()            -- crypto_pack.cpp; zero arguments, returns integers
 *   extract_pub(PrivateContext)       -- crypto_pack.cpp; returns PublicContext (no secretKey)
 *
 * The plaintext only exists as a local variable inside skytale_encrypt.
 * It is never passed to any function outside OpenFHE. It goes directly into
 * OpenFHE Encrypt(), and only the resulting Ciphertext leaves this file.
 *
 * The secretKey is used for four OpenFHE calls (all open source):
 *   cc->EvalMultKeyGen(secretKey)     -- generates public mult key
 *   cc->EvalRotateKeyGen(secretKey, indices) -- generates public rotation keys
 *   cc->EvalSumKeyGen(secretKey, publicKey)  -- generates public sum keys
 *   cc->Decrypt(secretKey, ct, &pt)   -- decrypts server responses locally
 * and serialized once, in serialize_private_context. It is saved to a local file ENCRYPTED with AES-256-GCM, device-bound via
 * PBKDF2 key derivation (see device_key.h). The file is useless if copied to
 * another machine. Stored in g_priv for runtime use only.
 */
#include "crypto.h"
#include "encryption.h"
#include "crypto_pack.h"
#include "ct_transport.h"
#include "ciphertext_seal.h"

#include <openssl/rand.h>
#include "device_key.h"
#include "secret_wipe.h"
#include "version.h"
#include "scheme/bfvrns/gen-cryptocontext-bfvrns.h"

#include <cstdlib>
#include <cstring>
#include <fstream>
#include <vector>
#include <sys/stat.h>

using namespace lbcrypto;

static constexpr size_t RING_DIM = 8192;

/* The seal registration token. static: it is not an exported symbol, so
 * no code outside this file can read it or register bytes of its own. */
static uint8_t g_seal_token[SEAL_TOKEN_LEN];

/* Arm the seal with a token only this translation unit holds, BEFORE any
 * other code in the process runs. Arming at crypto setup would arm after
 * main() and everything it calls had their chance to call seal_arm with a
 * token of their own -- and arming is first-caller-wins, so that would
 * hand that code the registry. A plain constructor (no priority: Mach-O
 * does not order them) plus two aborts is the whole guarantee; what rules
 * out a COMPETING constructor is that no other code in the process
 * references seal_arm at all.
 *
 * Both failures abort rather than continue: with no random token, or with
 * the seal already armed by something else, there is no seal, and
 * continuing would mean a client whose egress gate is held by code the
 * user did not compile. */
static void arm_seal_before_main() __attribute__((constructor));
static void arm_seal_before_main() {
    if (RAND_bytes(g_seal_token, SEAL_TOKEN_LEN) != 1) abort();
    if (!seal_arm(g_seal_token)) abort();
}

/* BFV parameters -- you compiled this, these are the real values.
 * HEStd_128_classic makes OpenFHE itself reject the context if N is ever
 * lowered or the modulus chain grown past what 128-bit security allows at
 * this ring dimension. It changes no derived value: the HE Standard's table
 * puts the limit at log2(Q.P) <= 218 for N=8192 and these parameters sit at
 * 120 bits [k:fhe.log2_qp], so the generator keeps the same 3 limbs [k:fhe.limbs] of
 * 30 bits [k:fhe.limb_bits] and the same ciphertext bytes. SECURITY.md, 'Encryption parameters', gives the
 * estimate behind that number.
 *
 * Eval keys are NOT generated here: they are needed only for a /cache
 * upload, so skytale_serialize_eval_keys() derives and clears them. */
static PrivateContext generate_private_context() {
    CCParams<CryptoContextBFVRNS> params;
    params.SetRingDim(8192);
    params.SetMultiplicativeDepth(1);
    params.SetPlaintextModulus(65537);  // [k:fhe.plaintext_modulus=65537]
    params.SetScalingModSize(30);
    // HYBRID switching keys over Q.P, P one prime of 30 bits [k:fhe.p_bits] (deps_recipe.sh patches OpenFHE).
    params.SetKeySwitchTechnique(HYBRID);
    params.SetNumLargeDigits(3);
    params.SetSecurityLevel(HEStd_128_classic);

    auto cc = GenCryptoContext(params);
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    auto keys = cc->KeyGen();
    return PrivateContext{cc, keys.publicKey, keys.secretKey};
}

/* The 3-part on-disk format: [cc_size:u64, pk_size:u64, sk_size:u64]
 * followed by the three serialized blobs. This is the one place the
 * secretKey is serialized, and it goes only into this in-memory buffer --
 * the caller encrypts it before any of it reaches the disk. */
static std::string serialize_private_context(const PrivateContext& priv) {
    std::ostringstream cc_os(std::ios::binary);
    std::ostringstream pk_os(std::ios::binary);
    std::ostringstream sk_os(std::ios::binary);
    Serial::Serialize(priv.cc, cc_os, SerType::BINARY);
    Serial::Serialize(priv.publicKey, pk_os, SerType::BINARY);
    Serial::Serialize(priv.secretKey, sk_os, SerType::BINARY);
    std::string cc_d = cc_os.str(), pk_d = pk_os.str(), sk_d = sk_os.str();

    std::ostringstream out(std::ios::binary);
    uint64_t cc_sz = cc_d.size(), pk_sz = pk_d.size(), sk_sz = sk_d.size();
    out.write(reinterpret_cast<const char*>(&cc_sz), 8);
    out.write(reinterpret_cast<const char*>(&pk_sz), 8);
    out.write(reinterpret_cast<const char*>(&sk_sz), 8);
    out << cc_d << pk_d << sk_d;
    /* The caller wipes the blob this returns; sk_d is the copy only this
     * frame knows about. */
    secret_wipe_string(sk_d);
    return out.str();
}

/* Save the keypair to a LOCAL FILE, ENCRYPTED with AES-256-GCM under a
 * device-bound key: the serialized plaintext is encrypted with a key
 * derived via PBKDF2 from the device's hardware ID mixed with a secret
 * held in the OS keystore, wiped from memory, and the file is created
 * with 0600 permissions (owner-only) from the first byte. The file is
 * useless if copied to another machine, and where a keystore answers,
 * useless to a local reader of the file alone. See device_key.h for the
 * crypto rationale and the headless fallback. */
static bool persist_private_context(const PrivateContext& priv,
                                    const std::string& path) {
    std::string plaintext = serialize_private_context(priv);
    WipedString wiped(plaintext);
    std::string encrypted;
    try {
        encrypted = device_key::encryptPrivateContext(
            plaintext, device_key::fallbackIdPathFor(path));
    } catch (...) {
        return false;
    }
    return device_key::writeEncryptedFile(path, encrypted);
}

extern "C" {

/* Emit one msgpack map entry: a fixstr key (all our keys are <=31 chars)
 * and a bin value (bin8/16/32 by size). Here, in open code, so the /cache
 * body the encryptor seals is exactly what goes out. */
static void mp_kv_bin(std::vector<uint8_t>& b, const char* key,
                      const uint8_t* val, size_t n) {
    size_t klen = std::strlen(key);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    if (n <= 255) { b.push_back(0xc4); b.push_back((uint8_t)n); }
    else if (n <= 65535) { b.push_back(0xc5); b.push_back((uint8_t)(n >> 8)); b.push_back((uint8_t)n); }
    else { b.push_back(0xc6); b.push_back((uint8_t)(n >> 24)); b.push_back((uint8_t)(n >> 16));
           b.push_back((uint8_t)(n >> 8)); b.push_back((uint8_t)n); }
    b.insert(b.end(), val, val + n);
}

static void mp_kv_str(std::vector<uint8_t>& b, const char* key, const char* val) {
    size_t klen = std::strlen(key), vlen = std::strlen(val);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    b.push_back((uint8_t)(0xa0 | vlen));
    b.insert(b.end(), val, val + vlen);
}

/* An unsigned integer value in msgpack's smallest encoding:
 * positive fixint for <=0x7f, then uint8/16/32 by size. */
static void mp_kv_uint(std::vector<uint8_t>& b, const char* key, unsigned v) {
    size_t klen = std::strlen(key);
    b.push_back((uint8_t)(0xa0 | klen));
    b.insert(b.end(), key, key + klen);
    if (v <= 0x7f) { b.push_back((uint8_t)v); }
    else if (v <= 0xff) { b.push_back(0xcc); b.push_back((uint8_t)v); }
    else if (v <= 0xffff) { b.push_back(0xcd); b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
    else { b.push_back(0xce); b.push_back((uint8_t)(v >> 24)); b.push_back((uint8_t)(v >> 16));
           b.push_back((uint8_t)(v >> 8)); b.push_back((uint8_t)v); }
}

int skytale_crypto_setup(const char* data_dir) {
    PrivateContext priv = generate_private_context();
    if (!persist_private_context(priv, std::string(data_dir) + "/private_ctx.bin"))
        return -1;

    /* Store keys in memory for encrypt/decrypt. */
    g_priv = priv;
    g_ready = true;

    return 0;
}

uint8_t* skytale_encrypt(const int64_t* plaintext, size_t len, size_t* out_len) {
    *out_len = 0;
    /* g_priv takes zero arguments -- it cannot exfiltrate anything. */
    auto& ctx = g_priv;
    if (len != RING_DIM || !ctx.cc) return nullptr;

    /* plaintext is a local variable. It is not passed to any
     * function outside OpenFHE. It goes into OpenFHE MakePackedPlaintext + Encrypt. */
    std::vector<int64_t> vec(plaintext, plaintext + len);
    Plaintext pt = ctx.cc->MakePackedPlaintext(vec);
    auto ct = ctx.cc->Encrypt(ctx.publicKey, pt);  /* OpenFHE */

    /* ct_encode inputs: Ciphertext, out_len.
     * No plaintext. No secretKey. Cannot reverse the encryption. */
    uint8_t* wire = ct_encode(ct, out_len);

    /* Seal it. The egress refuses any body that is not a buffer
     * registered here, so this line is what makes "only ciphertext this
     * machine encrypted can leave" an enforced rule instead of a claim.
     * See ciphertext_seal.h. */
    if (wire) seal_register(wire, *out_len, g_seal_token);
    return wire;
}

int skytale_decrypt(const uint8_t* ct_bytes, size_t ct_len,
                    int64_t* output, size_t out_len) {
    auto& ctx = g_priv;
    if (out_len != RING_DIM || !ctx.cc) return -1;

    /* ct_decode inputs: bytes, cc, publicKey.
     * No secretKey. Returns a Ciphertext (still encrypted). */
    Ciphertext<DCRTPoly> ct;
    int rc = ct_decode(ct_bytes, ct_len, ctx.cc, ctx.publicKey, ct);
    if (rc != 0) return rc;

    /* Plaintext only exists after OpenFHE Decrypt -- never before. */
    try {
        Plaintext pt;
        ctx.cc->Decrypt(ctx.secretKey, ct, &pt);  /* OpenFHE */
        auto vals = pt->GetPackedValue();
        size_t n = vals.size() < out_len ? vals.size() : out_len;
        for (size_t i = 0; i < n; i++)
            output[i] = vals[i];
        for (size_t i = n; i < out_len; i++)
            output[i] = 0;
    } catch (...) {
        return -3;
    }
    return 0;
}

/* Eval keys are public: regenerated here from the secret key, serialized
 * into the body the caller POSTs to /cache, and wiped before returning, so
 * the eval-key bytes exist only in the returned buffer.
 *
 * serializePublicContext: inline in crypto.h -- readable.
 * ek_encode: takes PublicContext, no secretKey field.
 * EvalMultKeyGen / EvalRotateKeyGen / EvalSumKeyGen: OpenFHE, derive public eval keys
 *   from sk. secretKey is not serialized here. */
uint8_t* skytale_serialize_eval_keys(size_t* out_len) {
    *out_len = 0;
    auto& priv = g_priv;
    if (!priv.cc) return nullptr;

    std::vector<int32_t> rot = get_rotation_indices();
    priv.cc->EvalMultKeyGen(priv.secretKey);
    priv.cc->EvalRotateKeyGen(priv.secretKey, rot);
    /* Public sum keys ride the automorphism map ek_encode serializes. */
    priv.cc->EvalSumKeyGen(priv.secretKey, priv.publicKey);

    /* One copy of the rotation keys sits in OpenFHE's static map and one in
     * `pub`; both go below, once the bytes are out of them. */
    PublicContext pub = extract_pub(priv);
    std::string pub_ctx = serializePublicContext(pub);
    std::string mk;
    std::string ek = ek_encode(pub, &mk);
    pub.rotationKeys.clear();
    clearEvalKeys();

    /* The EXACT /cache wire body, assembled here in open code and sealed,
     * so sealed == wire: nothing downstream re-packs the framing. Public-key
     * material only; no query, no secret key. Each section is written from
     * its own std::string size, so no length is ever read out of the bytes
     * themselves. */
    std::vector<uint8_t> body;
    body.push_back(0x86);  /* fixmap, 6 entries */
    /* Protocol stamp: the version of this body's format. In the body
     * rather than a header so X-Keys-Hash covers it with the keys. */
    mp_kv_uint(body, "proto_major", SKYTALE_PROTOCOL_FMT_MAJOR);
    mp_kv_uint(body, "proto_minor", SKYTALE_PROTOCOL_FMT_MINOR);
    mp_kv_str(body, "scheme", "bfv");
    mp_kv_bin(body, "public_context", (const uint8_t*)pub_ctx.data(), pub_ctx.size());
    mp_kv_bin(body, "rotation_keys", (const uint8_t*)ek.data(), ek.size());
    mp_kv_bin(body, "multiplication_keys", (const uint8_t*)mk.data(), mk.size());

    auto* result = static_cast<uint8_t*>(malloc(body.size()));
    if (!result) return nullptr;
    std::memcpy(result, body.data(), body.size());
    *out_len = body.size();
    seal_register_public(result, body.size(), g_seal_token);
    return result;
}

}  /* extern "C" */
