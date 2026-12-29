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

#ifndef PRIVATE_JOIN_AND_COMPUTE_EC_COMMUTATIVE_CIPHER_H_
#define PRIVATE_JOIN_AND_COMPUTE_EC_COMMUTATIVE_CIPHER_H_

#include <memory>
#include <string>
#include <utility>

#include "absl/status/statusor.h"
#include "absl/strings/string_view.h"
#include "private_join_and_compute/crypto/big_num.h"
#include "private_join_and_compute/crypto/context.h"
#include "private_join_and_compute/crypto/ec_group.h"
#include "private_join_and_compute/crypto/ec_point.h"

namespace private_join_and_compute {

// Domain separation tag used for RFC 9380 SSWU_RO hash-to-curve operations.
inline constexpr absl::string_view kEcCommutativeCipherDst =
    "ECCommutativeCipher";

// ECCommutativeCipher class with the property that K1(K2(a)) = K2(K1(a))
// where K(a) is encryption with the key K. https://eprint.iacr.org/2008/356.pdf
//
// This class allows two parties to determine if they share the same value,
// without revealing the sensitive value to each other.
//
// This class also allows homomorphically re-encrypting an ElGamal ciphertext
// with an EC cipher key K. If the original ciphertext was an encryption of m,
// then the re-encrypted ciphertext is effectively an encryption of K(m). This
// re-encryption does not re-randomize the ciphertext, and so is only secure
// when the underlying messages "m" are pseudorandom.
//
// The encryption is performed over an elliptic curve.
//
// This class is not thread-safe.
//
// Security: The provided bit security is half the number of bits of the
//  underlying curve. For example, using curve NID_secp384r1 gives 192
//  bit security.
//
// Example: To generate a cipher with a new private key for the named curve
//    NID_secp384r1. The key can be securely stored and reused.
//    #include <openssl/obj_mac.h>
//    std::unique_ptr<ECCommutativeCipher> cipher =
//        ECCommutativeCipher::CreateWithNewKey(
//            NID_secp384r1, ECCommutativeCipher::HashType::SSWU_RO);
//    string key_bytes = cipher->GetPrivateKeyBytes();
//
//  Example: To generate a cipher with an existing private key for the named
//    curve NID_secp384r1.
//    #include <openssl/obj_mac.h>
//    std::unique_ptr<ECCommutativeCipher> cipher =
//        ECCommutativeCipher::CreateFromKey(
//            NID_secp384r1, key_bytes,
//            ECCommutativeCipher::HashType::SSWU_RO);
//
// Example: To encrypt a message using a std::unique_ptr<ECCommutativeCipher>
//    cipher generated as above.
//    string encrypted_string = cipher->Encrypt("secret");
//
// Example: To re-encrypt a message already encrypted by another party using a
//    std::unique_ptr<ECCommutativeCipher> cipher generated as above.
//    absl::StatusOr<string> double_encrypted_string =
//        cipher->ReEncrypt(encrypted_string);
//
// Example: To decrypt a message that has already been encrypted by the same
//    party using a std::unique_ptr<ECCommutativeCipher> cipher generated as
//    above.
//    absl::StatusOr<string> decrypted_string =
//        cipher->Decrypt(encrypted_string);
//
// Example: To re-encrypt a message that has already been encrypted using a
// std::unique_ptr<CommutativeElGamal> ElGamal key:
//    absl::StatusOr<std::pair<string, string>> double_encrypted_string =
//        cipher->ReEncryptElGamalCiphertext(elgamal_ciphertext);

class ECCommutativeCipher {
 public:
  // The hash function used by the ECCommutativeCipher in order to hash strings
  // to EC curve points.
  enum HashType {
    SHA256,
    SHA384,
    SHA512,
    SSWU_RO,
  };

  // Check for valid HashType.
  static bool ValidateHashType(HashType hash_type);

  // Check for valid HashType.
  static bool ValidateHashType(int hash_type);

  // ECCommutativeCipher is neither copyable nor assignable.
  ECCommutativeCipher(const ECCommutativeCipher&) = delete;
  ECCommutativeCipher& operator=(const ECCommutativeCipher&) = delete;

  // Creates an ECCommutativeCipher object with a new random private key.
  // Use this method when the key is created for the first time or it needs to
  // be refreshed.
  // Returns INVALID_ARGUMENT status instead if the curve_id is not valid or
  // hash_type is not supported for the given curve, or INTERNAL status when
  // crypto operations are not successful.
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> CreateWithNewKey(
      int curve_id, HashType hash_type);

  // Creates an ECCommutativeCipher object with the given private key.
  // A new key should be created for each session and all values should be
  // unique in one session because the encryption is deterministic.
  // Use this when the key is stored securely to be used at different steps of
  // the protocol in the same session or by multiple processes.
  // Returns INVALID_ARGUMENT status instead if the private_key is not valid for
  // the given curve, the curve_id is not valid, or hash_type is not supported
  // for the given curve.
  // Returns INTERNAL status when crypto operations are not successful.
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> CreateFromKey(
      int curve_id, absl::string_view key_bytes, HashType hash_type);
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> CreateFromKey(
      int curve_id, absl::string_view key_bytes, HashType hash_type,
      ECGroup group, std::unique_ptr<Context> context);

  // Same as above, but accepts the private key directly as a BigNum without
  // serializing key bytes to a plain std::string. Safe to call with a BigNum
  // created from any Context (including one that is later destroyed), as the
  // scalar is duplicated and bound to the cipher's internal Context.
  // For the 5-argument overload, `group` must have been created with
  // `context.get()`.
  // Returns INVALID_ARGUMENT if `context` is null, `curve_id` does not match
  // `group.GetCurveId()`, `private_key` is not in [1, order), or `hash_type`
  // is not supported for the curve. Returns INTERNAL if OpenSSL operations
  // (such as BN_dup) fail.
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> CreateFromKey(
      int curve_id, const BigNum& private_key, HashType hash_type);
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> CreateFromKey(
      int curve_id, const BigNum& private_key, HashType hash_type,
      ECGroup group, std::unique_ptr<Context> context);

  // Creates an ECCommutativeCipher object with a new private key generated from
  // the given seed and index.  This will deterministically generate a key and
  // this should not be re-used across multiple sessions.  The seed should be a
  // cryptographically strong random string of at least 16 bytes.
  // Returns INVALID_ARGUMENT status if the curve_id is not valid, the seed is
  // too short, or hash_type is not supported for the given curve.
  // Returns INTERNAL status when crypto operations are not successful.
  static absl::StatusOr<std::unique_ptr<ECCommutativeCipher>>
  CreateWithKeyFromSeed(int curve_id, absl::string_view seed_bytes,
                        absl::string_view tag_bytes, HashType hash_type);

  // Clones the ECCommutativeCipher object.
  // Returns INTERNAL status when crypto operations are not successful.
  //
  // This method is thread-safe.
  absl::StatusOr<std::unique_ptr<ECCommutativeCipher>> Clone() const;

  // Encrypts a string with the private key to a point on the elliptic curve.
  //
  // To encrypt, the string is hashed to a point on the curve which is then
  // multiplied with the private key.
  //
  // The resulting point is returned encoded in compressed form as defined in
  // ANSI X9.62 ECDSA.
  //
  // Returns an INVALID_ARGUMENT error code if an error occurs.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> Encrypt(absl::string_view plaintext);

  // Encrypts a string with a given private key to a point on the elliptic
  // curve.
  //
  // To encrypt, the string is hashed to a point on the curve which is then
  // multiplied with the private key.
  //
  // The resulting point is returned encoded in compressed form as defined in
  // ANSI X9.62 ECDSA.
  //
  // Returns an INVALID_ARGUMENT error code if an error occurs.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> Encrypt(absl::string_view plaintext,
                                      const BigNum& private_key);

  // Encrypts an encoded point with the private key.
  //
  // Returns an INVALID_ARGUMENT error code if the input is not a valid encoding
  // of a point on this curve as defined in ANSI X9.62 ECDSA.
  //
  // The result is a point encoded in compressed form.
  //
  // This method can also be used to encrypt a value that has already been
  // hashed to the curve.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> ReEncrypt(absl::string_view ciphertext);

  // Encrypts an encoded point with a given private key.
  //
  // Returns an INVALID_ARGUMENT error code if the input is not a valid encoding
  // of a point on this curve as defined in ANSI X9.62 ECDSA.
  //
  // The result is a point encoded in compressed form.
  //
  // This method can also be used to encrypt a value that has already been
  // hashed to the curve.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> ReEncrypt(absl::string_view ciphertext,
                                        const BigNum& private_key);

  // Encrypts an ElGamal ciphertext with the private key.
  //
  // Returns an INVALID_ARGUMENT error code if the input is not a valid encoding
  // of an ElGamal ciphertext on this curve as defined in ANSI X9.62 ECDSA.
  //
  // The result is another ElGamal ciphertext, encoded in compressed form.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::pair<std::string, std::string>>
  ReEncryptElGamalCiphertext(
      const std::pair<std::string, std::string>& elgamal_ciphertext);

  // Decrypts an encoded point with the private key.
  //
  // Returns an INVALID_ARGUMENT error code if the input is not a valid encoding
  // of a point on this curve as defined in ANSI X9.62 ECDSA.
  //
  // The result is a point encoded in compressed form.
  //
  // If the input point was double-encrypted, once with this key and once with
  // another key, then the result point is single-encrypted with the other key.
  //
  // If the input point was single encrypted with this key, then the result
  // point is the original, unencrypted point. Note that this will not reverse
  // hashing to the curve.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> Decrypt(absl::string_view ciphertext);

  // Decrypts an encoded point with a given private key.
  //
  // Returns an INVALID_ARGUMENT error code if the input is not a valid encoding
  // of a point on this curve as defined in ANSI X9.62 ECDSA or if `private_key`
  // is not in [1, order), or INTERNAL if an OpenSSL operation fails. Safe to
  // call with a `private_key` from any (including already-destroyed) Context.
  //
  // The result is a point encoded in compressed form.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> Decrypt(absl::string_view ciphertext,
                                      const BigNum& private_key);

  // Hashes a string to a point on the elliptic curve using the
  // "try-and-increment" method.
  // See Section 5.2 of https://crypto.stanford.edu/~dabo/papers/bfibe.pdf.
  //
  // The resulting point is returned encoded in compressed form as defined in
  // ANSI X9.62 ECDSA.
  //
  // Returns an INVALID_ARGUMENT error code if an error occurs.
  //
  // This method is not threadsafe.
  absl::StatusOr<std::string> HashToTheCurve(absl::string_view plaintext);

  // Generates a new cryptographically strong random private key in (0, order)
  // for this cipher's group.
  //
  // Returns a BigNum (bound to `context_`) to match Encrypt()/ReEncrypt()
  // without raw-byte serialization or requiring a caller-owned Context.
  // Do not call BN_CTX-backed BigNum methods on the returned key (or copies or
  // values derived from it) concurrently with or after destroying this cipher;
  // passing it to Encrypt()/ReEncrypt()/Decrypt(), comparisons, and
  // ToBytes()/ToBytesPadded() is safe.
  //
  // This method is not threadsafe.
  BigNum GeneratePrivateKey();

  // Returns the private key bytes so the key can be stored and reused.
  std::string GetPrivateKeyBytes() const;

  // Returns an owning duplicate of the private key scalar, independent of this
  // cipher's internal Context and automatically cleansed on destruction.
  // Returns INTERNAL if OpenSSL operations (such as BN_dup) fail.
  //
  // This method is thread-safe.
  absl::StatusOr<BigNum::BignumPtr> DuplicatePrivateKey() const;

  // Returns true if `other` uses the same curve and has the same private key
  // scalar as this cipher, using a constant-time comparison without leaving
  // uncleared key bytes on the heap or stack.
  //
  // This method is thread-safe.
  bool HasSamePrivateKey(const ECCommutativeCipher& other) const;

  // Returns the order of the group.
  const BigNum& GetOrder() const;

 private:
  // Creates a new ECCommutativeCipher object with the given private key for
  // the given EC group.
  ECCommutativeCipher(std::unique_ptr<Context> context, ECGroup group,
                      BigNum private_key, HashType hash_type);
  ECCommutativeCipher(std::unique_ptr<Context> context, ECGroup group,
                      BigNum private_key, BigNum private_key_inverse,
                      HashType hash_type);

  // Encrypts a point by multiplying the point with the private key.
  absl::StatusOr<ECPoint> Encrypt(const ECPoint& point);

  // Hashes a string to a point on the elliptic curve.
  absl::StatusOr<ECPoint> HashToTheCurveInternal(absl::string_view plaintext);

  // Context used for storing temporary values to be reused across openssl
  // function calls for better performance.
  std::unique_ptr<Context> context_;

  // The EC Group representing the curve definition.
  const ECGroup group_;

  // The private key used for encryption.
  const BigNum private_key_;

  // The private key inverse, used for decryption.
  const BigNum private_key_inverse_;

  // The hash function used by the cipher.
  const HashType hash_type_;
};

}  // namespace private_join_and_compute

#endif  // PRIVATE_JOIN_AND_COMPUTE_EC_COMMUTATIVE_CIPHER_H_
