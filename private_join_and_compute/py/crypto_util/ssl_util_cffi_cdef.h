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

/* NOLINTBEGIN(build/header_guard) */

typedef ... BN_CTX;
typedef ... BIGNUM;
typedef ... BN_MONT_CTX;
typedef ... BN_GENCB;
typedef ... EVP_PKEY;
typedef ... EC_KEY;
typedef ... EC_GROUP;
typedef ... EC_POINT;
typedef ... FILE;

const char* SSLeay_version(int t);

void ERR_error_string_n(uint32_t e, char* buf, size_t len);
uint32_t ERR_get_error(void);

BIGNUM* BN_new(void);
void BN_free(BIGNUM* a);
int BN_num_bits(const BIGNUM* a);
BIGNUM* BN_bin2bn(const unsigned char* s, int len, BIGNUM* ret);
int BN_bn2bin(const BIGNUM* a, unsigned char* to);
BN_CTX* BN_CTX_new(void);
void BN_CTX_free(BN_CTX* c);
int BN_mod_exp(BIGNUM* r, const BIGNUM* a, const BIGNUM* p, const BIGNUM* m,
               BN_CTX* ctx);
int BN_mod_mul(BIGNUM* r, const BIGNUM* a, const BIGNUM* b, const BIGNUM* m,
               BN_CTX* ctx);
int BN_generate_prime_ex(BIGNUM* ret, int bits, int safe, const BIGNUM* add,
                         const BIGNUM* rem, BN_GENCB* cb);
int BN_is_prime_ex(const BIGNUM* a, int nchecks, BN_CTX* ctx, BN_GENCB* cb);
int BN_mul(BIGNUM* r, const BIGNUM* a, const BIGNUM* b, BN_CTX* ctx);
int BN_div(BIGNUM* dv, BIGNUM* rem, const BIGNUM* m, const BIGNUM* d,
           BN_CTX* ctx);
int BN_exp(BIGNUM* r, const BIGNUM* a, const BIGNUM* p, BN_CTX* ctx);
void RAND_seed(const void* buf, int num);
int BN_gcd(BIGNUM* r, const BIGNUM* a, const BIGNUM* b, BN_CTX* ctx);
BIGNUM* BN_mod_inverse(BIGNUM* ret, const BIGNUM* a, const BIGNUM* n,
                       BN_CTX* ctx);
BIGNUM* BN_mod_sqrt(BIGNUM* ret, const BIGNUM* a, const BIGNUM* n, BN_CTX* ctx);
int BN_add(BIGNUM* r, const BIGNUM* a, const BIGNUM* b);
int BN_sub(BIGNUM* r, const BIGNUM* a, const BIGNUM* b);
int BN_nnmod(BIGNUM* r, const BIGNUM* m, const BIGNUM* d, BN_CTX* ctx);
int BN_rand_range(BIGNUM* rnd, const BIGNUM* range);
int BN_lshift(BIGNUM* r, const BIGNUM* a, int n);
int BN_rshift(BIGNUM* r, const BIGNUM* a, int n);
int BN_cmp(const BIGNUM* a, const BIGNUM* b);
int BN_is_bit_set(const BIGNUM* a, int n);

EVP_PKEY* EVP_PKEY_new(void);
void EVP_PKEY_free(EVP_PKEY* pkey);
int EVP_PKEY_set1_EC_KEY(EVP_PKEY* pkey, EC_KEY* key);
EC_KEY* EVP_PKEY_get1_EC_KEY(EVP_PKEY* pkey);

EC_KEY* EC_KEY_new(void);
void EC_KEY_free(EC_KEY* key);
EC_KEY* EC_KEY_new_by_curve_name(int nid);
int EC_KEY_generate_key(EC_KEY* key);
void EC_KEY_set_asn1_flag(EC_KEY* key, int flag);
const EC_POINT* EC_KEY_get0_public_key(const EC_KEY* key);
int EC_KEY_set_public_key(EC_KEY* key, const EC_POINT* pub);
const BIGNUM* EC_KEY_get0_private_key(const EC_KEY* key);
int EC_KEY_set_private_key(EC_KEY* key, const BIGNUM* prv);
int EC_KEY_check_key(const EC_KEY* key);

void EC_GROUP_free(EC_GROUP* group);
int EC_GROUP_get_order(const EC_GROUP* group, BIGNUM* order, BN_CTX* ctx);
EC_GROUP* EC_GROUP_new_by_curve_name(int nid);
const EC_POINT* EC_GROUP_get0_generator(const EC_GROUP* group);
int EC_GROUP_get_curve_GFp(const EC_GROUP* group, BIGNUM* p, BIGNUM* a,
                           BIGNUM* b, BN_CTX* ctx);

EC_POINT* EC_POINT_new(const EC_GROUP* group);
EC_POINT* EC_POINT_dup(const EC_POINT* src, const EC_GROUP* group);
void EC_POINT_free(EC_POINT* point);
int EC_POINT_mul(const EC_GROUP* group, EC_POINT* r, const BIGNUM* g_scalar,
                 const EC_POINT* p, const BIGNUM* p_scalar, BN_CTX* ctx);
int EC_POINT_add(const EC_GROUP* group, EC_POINT* r, const EC_POINT* a,
                 const EC_POINT* b, BN_CTX* ctx);
size_t EC_POINT_point2oct(const EC_GROUP* group, const EC_POINT* p, int form,
                          unsigned char* buf, size_t len, BN_CTX* ctx);
int EC_POINT_oct2point(const EC_GROUP* group, EC_POINT* p,
                       const unsigned char* buf, size_t len, BN_CTX* ctx);
int EC_POINT_is_on_curve(const EC_GROUP* group, const EC_POINT* point,
                         BN_CTX* ctx);
int EC_POINT_is_at_infinity(const EC_GROUP* group, const EC_POINT* point);
int EC_POINT_set_to_infinity(const EC_GROUP* group, EC_POINT* point);
int EC_POINT_cmp(const EC_GROUP* group, const EC_POINT* a, const EC_POINT* b,
                 BN_CTX* ctx);
int EC_POINT_set_affine_coordinates_GFp(const EC_GROUP* group, EC_POINT* p,
                                        const BIGNUM* x, const BIGNUM* y,
                                        BN_CTX* ctx);
int EC_hash_to_curve_p256_xmd_sha256_sswu(const EC_GROUP* group, EC_POINT* out,
                                          const uint8_t* dst, size_t dst_len,
                                          const uint8_t* msg, size_t msg_len);
int EC_hash_to_curve_p384_xmd_sha384_sswu(const EC_GROUP* group, EC_POINT* out,
                                          const uint8_t* dst, size_t dst_len,
                                          const uint8_t* msg, size_t msg_len);

int PEM_write_PUBKEY(FILE* fp, EVP_PKEY* x);
int PEM_write_PrivateKey(FILE* fp, EVP_PKEY* x, const void* enc,
                         unsigned char* kstr, int klen, void* cb, void* u);
EVP_PKEY* PEM_read_PrivateKey(FILE* fp, EVP_PKEY** x, void* cb, void* u);

BN_MONT_CTX* BN_MONT_CTX_new(void);
int BN_MONT_CTX_set(BN_MONT_CTX* mont, const BIGNUM* m, BN_CTX* ctx);
void BN_MONT_CTX_free(BN_MONT_CTX* mont);
int BN_mod_mul_montgomery(BIGNUM* r, const BIGNUM* a, const BIGNUM* b,
                          BN_MONT_CTX* mont, BN_CTX* ctx);
int BN_to_montgomery(BIGNUM* r, const BIGNUM* a, BN_MONT_CTX* mont,
                     BN_CTX* ctx);
int BN_from_montgomery(BIGNUM* r, const BIGNUM* a, BN_MONT_CTX* mont,
                       BN_CTX* ctx);
BIGNUM* BN_copy(BIGNUM* a, const BIGNUM* b);
BIGNUM* BN_dup(const BIGNUM* a);

/* NOLINTEND(build/header_guard) */
