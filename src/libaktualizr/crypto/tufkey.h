#ifndef CRYPTO_TUFKEY_H_
#define CRYPTO_TUFKEY_H_

#include <openssl/types.h>

#include <memory>
#include <optional>
#include <string>

#include "libaktualizr/types.h"

/**
 * How signatures of one TUF "method" are verified.
 *
 * Methods without an entry in the built-in table are verified generically: the method name is used as the
 * OpenSSL algorithm name for both the key and the signature, without a separate digest (Ed25519, ML-DSA, SLH-DSA
 * and provider algorithms work this way). Methods that need extra parameters (a digest, a curve, padding) have an
 * entry in the table.
 */
struct SignatureScheme {
  std::string key_algorithm;        // OpenSSL key type the key must have (EVP_PKEY_is_a)
  std::string signature_algorithm;  // OpenSSL signature algorithm (EVP_SIGNATURE_fetch)
  std::string group;                // required named curve, empty if none
  std::string digest;               // message digest, empty for one-shot algorithms
  bool rsa_pss{false};              // PSS padding, MGF1 with the same digest, salt length recovered
  int min_bits{0};                  // smallest accepted key size, 0 if none

  /** Look up the scheme for a TUF signature method (case-insensitive). Returns nullopt if unsupported. */
  static std::optional<SignatureScheme> ForMethod(const std::string &method);

  /** Whether keys of this algorithm, curve and size can be used with the scheme. */
  bool FitsKey(EVP_PKEY *pkey) const;
};

/** The KeyType of an OpenSSL key, kUnknown if it can't be represented. */
KeyType KeyTypeOf(EVP_PKEY *pkey);

/** The KeyType of a PEM SubjectPublicKeyInfo, kUnknown if it can't be parsed. */
KeyType KeyTypeOfPem(const std::string &public_key_pem);

/**
 * Sign message with a PEM private key, using the given TUF method (same schemes as TufPublicKey::Verify).
 * Returns the raw signature, or an empty string on failure.
 */
std::string TufSign(const std::string &method, const std::string &private_key_pem, const std::string &message);

/**
 * A public key from TUF/Uptane metadata (root or delegations), parsed once.
 *
 * Keys are read as PEM SubjectPublicKeyInfo, so any algorithm known to OpenSSL or a loaded provider can be parsed.
 * Ed25519 keys may also be given as 64 hex characters (raw key), the encoding TUF 1.0 specifies for "ed25519" keys.
 * aktualizr and ota-tuf write PEM; hex is accepted to read standard TUF metadata and the Uptane test vectors.
 */
class TufPublicKey {
 public:
  enum class VerifyResult { kValid, kInvalid, kUnsupportedMethod, kMethodKeyMismatch };

  /**
   * Parse the "keytype" and "keyval.public" of a TUF key.
   * Returns nullopt if the key can't be parsed, or if keytype names a known algorithm that contradicts the key.
   */
  static std::optional<TufPublicKey> Parse(const std::string &keytype, const std::string &public_value);

  /** Verify a base64-encoded signature made with the given TUF method over message. */
  VerifyResult Verify(const std::string &method, const std::string &signature_b64, const std::string &message) const;

  /** DER encoding of the SubjectPublicKeyInfo; identifies the key independently of its text encoding. */
  const std::string &Der() const { return der_; }

  /** Lowercase hex SHA-256 of Der(), see docs/adr/0001 in the workspace. */
  std::string KeyId() const;

  /** The key's type, as it would be configured for a device key. */
  KeyType Type() const { return KeyTypeOf(pkey_.get()); }

  bool operator==(const TufPublicKey &rhs) const { return der_ == rhs.der_; }
  bool operator!=(const TufPublicKey &rhs) const { return !(*this == rhs); }

 private:
  explicit TufPublicKey(std::shared_ptr<EVP_PKEY> pkey);

  std::shared_ptr<EVP_PKEY> pkey_;
  std::string der_;
};

#endif  // CRYPTO_TUFKEY_H_
