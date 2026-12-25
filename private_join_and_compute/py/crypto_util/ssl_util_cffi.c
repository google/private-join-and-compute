/*
 * Copyright 2019 Google LLC.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <stddef.h>
#include <stdint.h>

#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#ifndef OPENSSL_IS_BORINGSSL
static int EC_hash_to_curve_p256_xmd_sha256_sswu(
    const EC_GROUP* group, EC_POINT* out, const uint8_t* dst, size_t dst_len,
    const uint8_t* msg, size_t msg_len) {
  (void)group;
  (void)out;
  (void)dst;
  (void)dst_len;
  (void)msg;
  (void)msg_len;
  return 0;
}

static int EC_hash_to_curve_p384_xmd_sha384_sswu(
    const EC_GROUP* group, EC_POINT* out, const uint8_t* dst, size_t dst_len,
    const uint8_t* msg, size_t msg_len) {
  (void)group;
  (void)out;
  (void)dst;
  (void)dst_len;
  (void)msg;
  (void)msg_len;
  return 0;
}
#endif
