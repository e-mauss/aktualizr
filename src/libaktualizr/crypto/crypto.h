#ifndef CRYPTO_H_
#define CRYPTO_H_

#include <openssl/ossl_typ.h>           // for X509, BIO, ENGINE, EVP_PKEY

#include <algorithm>  // for copy
#include <array>      // for array
#include <cstdint>    // for uint64_t
#include <memory>     // for shared_ptr
#include <string>     // for string

#include "libaktualizr/types.h"  // for Hash, KeyType, Hash::Type
#include "utilities/utils.h"     // for StructGuard

#include <openssl/engine.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

// some older versions of openssl have BIO_new_mem_buf defined with first parameter of type (void*)
//   which is not true and breaks our build
#undef BIO_new_mem_buf
BIO *BIO_new_mem_buf(const void *, int);  // NOLINT(readability-redundant-declaration)

class MultiPartHasher {
 public:
  MultiPartHasher() = default;
  virtual ~MultiPartHasher() = default;
  MultiPartHasher(const MultiPartHasher &) = delete;
  MultiPartHasher(MultiPartHasher &&) = delete;
  MultiPartHasher &operator=(const MultiPartHasher &) = delete;
  MultiPartHasher &operator=(MultiPartHasher &&) = delete;

  using Ptr = std::shared_ptr<MultiPartHasher>;
  static Ptr create(Hash::Type hash_type);

  virtual void update(const unsigned char *part, uint64_t size) = 0;
  virtual void reset() = 0;
  virtual std::string getHexDigest() = 0;
  virtual Hash getHash() = 0;
};

/** Incremental hashing with an OpenSSL message digest. */
class MultiPartEvpHasher : public MultiPartHasher {
 public:
  MultiPartEvpHasher(const char *digest_name, Hash::Type hash_type);
  ~MultiPartEvpHasher() override = default;
  MultiPartEvpHasher(const MultiPartEvpHasher &) = delete;
  MultiPartEvpHasher(MultiPartEvpHasher &&) = delete;
  MultiPartEvpHasher &operator=(const MultiPartEvpHasher &) = delete;
  MultiPartEvpHasher &operator=(MultiPartEvpHasher &&) = delete;
  void update(const unsigned char *part, uint64_t size) override;
  void reset() override;
  std::string getHexDigest() override;
  Hash getHash() override { return Hash(hash_type_, getHexDigest()); }

 private:
  const EVP_MD *md_;
  Hash::Type hash_type_;
  StructGuard<EVP_MD_CTX> ctx_;
};

class MultiPartSHA512Hasher : public MultiPartEvpHasher {
 public:
  MultiPartSHA512Hasher() : MultiPartEvpHasher("SHA512", Hash::Type::kSha512) {}
};

class MultiPartSHA256Hasher : public MultiPartEvpHasher {
 public:
  MultiPartSHA256Hasher() : MultiPartEvpHasher("SHA256", Hash::Type::kSha256) {}
};

class Crypto {
 public:
  static std::string sha256digest(const std::string &text);
  /** A lower case, hexadecimal version of sha256digest */
  static std::string sha256digestHex(const std::string &text);
  static std::string sha512digest(const std::string &text);
  /** A lower case, hexadecimal version of sha512digest */
  static std::string sha512digestHex(const std::string &text);
  /** RSA-PSS (SHA-256) through the legacy RSA API; needed for keys in a PKCS#11 engine. */
  static std::string RSAPSSSign(ENGINE *engine, const std::string &private_key, const std::string &message);
  /**
   * Sign message with the method of key_type (KeyType::Method()). private_key is a PEM private key, or a key ID in
   * the engine if engine is set (RSA only). Returns the raw signature, or an empty string on failure.
   */
  static std::string Sign(KeyType key_type, ENGINE *engine, const std::string &private_key, const std::string &message);
  static bool parseP12(BIO *p12_bio, const std::string &p12_password, std::string *out_pkey, std::string *out_cert,
                       std::string *out_ca);
  static std::string extractSubjectCN(const std::string &cert);
  /** Generate a key of any type OpenSSL can generate; nullptr on failure. */
  static StructGuard<EVP_PKEY> generateKeyPairEVP(KeyType key_type);
  static StructGuard<EVP_PKEY> generateRSAKeyPairEVP(int bits);
  /**
   * Generate a signing key pair: the public key as PEM SubjectPublicKeyInfo, the private key as PEM PKCS#8.
   * Fails if the key type can't be generated or isn't usable for signatures.
   */
  static bool generateKeyPair(KeyType key_type, std::string *public_key, std::string *private_key);

  /** The type of a PEM public key, kUnknown if it can't be parsed. */
  static KeyType IdentifyKeyType(const std::string &public_key_pem);

  static StructGuard<X509> generateCert(int rsa_bits, int cert_days, const std::string &cert_c,
                                        const std::string &cert_st, const std::string &cert_o,
                                        const std::string &cert_cn, bool self_sign = false);
  static void signCert(const std::string &cacert_path, const std::string &capkey_path, X509 *certificate);
  static void serializeCert(std::string *pkey, std::string *cert, X509 *certificate);
};

#endif  // CRYPTO_H_
