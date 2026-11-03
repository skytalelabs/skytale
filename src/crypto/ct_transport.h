/*
 * ct_transport.cpp's interface: the ciphertext <-> wire-bytes codec.
 * Neither entry takes a secret key or a plaintext -- read ct_transport.cpp
 * to see that there is nothing for either of them to slip in.
 */
#pragma once

#include <cstddef>
#include <cstdint>

#include "crypto.h"

uint8_t* ct_encode(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct,
                   size_t* out_len);
int ct_decode(const uint8_t* bytes, size_t len,
              const lbcrypto::CryptoContext<lbcrypto::DCRTPoly>& cc,
              const lbcrypto::PublicKey<lbcrypto::DCRTPoly>& pk,
              lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct_out);
