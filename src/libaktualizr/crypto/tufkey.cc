#include "crypto/tufkey.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <map>

#include <boost/algorithm/hex.hpp>
#include <boost/algorithm/string/case_conv.hpp>
#include <boost/algorithm/string/predicate.hpp>

#include "crypto/crypto.h"
#include "logging/logging.h"
#include "utilities/utils.h"

namespace {

std::string OpensslError() {
  const unsigned long err = ERR_get_error();  // NOLINT(google-runtime-int)
  ERR_clear_error();
  if (err == 0) {
    return "no OpenSSL error";
  }
  return ERR_error_string(err, nullptr);
}

// Schemes that need more than the method name. Everything else is verified generically.
const std::map<std::string, SignatureScheme> &BuiltinSchemes() {
  static const std::map<std::string, SignatureScheme> schemes = [] {
    SignatureScheme ed25519;
    ed25519.key_algorithm = "ED25519";
    ed25519.signature_algorithm = "ED25519";

    SignatureScheme rsa_pss_sha256;
    rsa_pss_sha256.key_algorithm = "RSA";
    rsa_pss_sha256.signature_algorithm = "RSA";
    rsa_pss_sha256.digest = "SHA256";
    rsa_pss_sha256.rsa_pss = true;
    rsa_pss_sha256.min_bits = 2048;

    // ECDSA on P-256 with SHA-512, as ota-tuf signs it (JCA "SHA512withECDSA").
    SignatureScheme ec_prime256v1;
    ec_prime256v1.key_algorithm = "EC";
    ec_prime256v1.signature_algorithm = "ECDSA";
    ec_prime256v1.group = "prime256v1";
    ec_prime256v1.digest = "SHA512";

    // ECDSA on P-256 with SHA-256, the scheme name used by the TUF reference implementation.
    SignatureScheme ecdsa_nistp256 = ec_prime256v1;
    ecdsa_nistp256.digest = "SHA256";

    return std::map<std::string, SignatureScheme>{
        {"ed25519", ed25519},
        {"rsassa-pss", rsa_pss_sha256},  // legacy name used by aktualizr's own signatures
        {"rsassa-pss-sha256", rsa_pss_sha256},
        {"ecprime256v1", ec_prime256v1},
        {"ecdsa-sha2-nistp256", ecdsa_nistp256},
    };
  }();
  return schemes;
}

// OpenSSL key algorithm (and curve) for TUF keytypes that don't use the OpenSSL name.
struct KeytypeAlgorithm {
  std::string key_algorithm;
  std::string group;
};

KeytypeAlgorithm AlgorithmForKeytype(const std::string &keytype_lower) {
  if (keytype_lower == "ecprime256v1") {
    return {"EC", "prime256v1"};
  }
  // "ed25519", "rsa" and post-quantum names (e.g. "ml-dsa-65") are OpenSSL names already.
  return {keytype_lower, ""};
}

bool IsKnownKeyAlgorithm(const std::string &name) {
  EVP_KEYMGMT *keymgmt = EVP_KEYMGMT_fetch(nullptr, name.c_str(), nullptr);
  ERR_clear_error();
  if (keymgmt == nullptr) {
    return false;
  }
  EVP_KEYMGMT_free(keymgmt);
  return true;
}

bool HasGroup(EVP_PKEY *pkey, const std::string &group) {
  if (group.empty()) {
    return true;
  }
  std::array<char, 80> name{};
  size_t len = 0;
  if (EVP_PKEY_get_group_name(pkey, name.data(), name.size(), &len) != 1) {
    ERR_clear_error();
    return false;
  }
  return boost::algorithm::iequals(std::string(name.data(), len), group);
}

// Sets the parameters a scheme needs on a sign or verify context.
bool ConfigureContext(const SignatureScheme &scheme, EVP_PKEY_CTX *pctx, bool sign) {
  if (!scheme.rsa_pss) {
    return true;
  }
  // Signing uses a salt as long as the digest (as aktualizr always did); verification accepts any salt length.
  const int saltlen = sign ? RSA_PSS_SALTLEN_DIGEST : RSA_PSS_SALTLEN_AUTO;
  return EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1 &&
         EVP_PKEY_CTX_set_rsa_mgf1_md_name(pctx, scheme.digest.c_str(), nullptr) == 1 &&
         EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, saltlen) == 1;
}

const char *DigestName(const SignatureScheme &scheme) {
  return scheme.digest.empty() ? nullptr : scheme.digest.c_str();
}

bool IsHexEd25519(const std::string &value) {
  return value.size() == 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) { return std::isxdigit(c); });
}

}  // namespace

std::optional<SignatureScheme> SignatureScheme::ForMethod(const std::string &method) {
  if (method.empty()) {
    return std::nullopt;
  }
  const std::string method_lower = boost::algorithm::to_lower_copy(method);

  SignatureScheme scheme;
  const auto &builtin = BuiltinSchemes();
  auto it = builtin.find(method_lower);
  if (it != builtin.end()) {
    scheme = it->second;
  } else {
    scheme.key_algorithm = method_lower;
    scheme.signature_algorithm = method_lower;
  }

  EVP_SIGNATURE *signature = EVP_SIGNATURE_fetch(nullptr, scheme.signature_algorithm.c_str(), nullptr);
  if (signature == nullptr) {
    ERR_clear_error();
    return std::nullopt;
  }
  EVP_SIGNATURE_free(signature);

  if (!scheme.digest.empty()) {
    EVP_MD *md = EVP_MD_fetch(nullptr, scheme.digest.c_str(), nullptr);
    if (md == nullptr) {
      ERR_clear_error();
      return std::nullopt;
    }
    EVP_MD_free(md);
  }
  return scheme;
}

bool SignatureScheme::FitsKey(EVP_PKEY *pkey) const {
  return EVP_PKEY_is_a(pkey, key_algorithm.c_str()) == 1 && HasGroup(pkey, group) &&
         (min_bits == 0 || EVP_PKEY_get_bits(pkey) >= min_bits);
}

KeyType KeyTypeOf(EVP_PKEY *pkey) {
  if (pkey == nullptr) {
    return KeyType::kUnknown;
  }
  if (EVP_PKEY_is_a(pkey, "RSA") == 1) {
    return KeyType::FromName("RSA" + std::to_string(EVP_PKEY_get_bits(pkey)));
  }
  if (EVP_PKEY_is_a(pkey, "EC") == 1) {
    return HasGroup(pkey, "prime256v1") ? KeyType::FromName("ECPRIME256V1") : KeyType::kUnknown;
  }
  const char *name = EVP_PKEY_get0_type_name(pkey);
  return name == nullptr ? KeyType::kUnknown : KeyType::FromName(name);
}

KeyType KeyTypeOfPem(const std::string &public_key_pem) {
  StructGuard<BIO> bio(BIO_new_mem_buf(public_key_pem.data(), static_cast<int>(public_key_pem.size())), BIO_vfree);
  if (bio == nullptr) {
    return KeyType::kUnknown;
  }
  StructGuard<EVP_PKEY> pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
  ERR_clear_error();
  return KeyTypeOf(pkey.get());
}

std::string TufSign(const std::string &method, const std::string &private_key_pem, const std::string &message) {
  const std::optional<SignatureScheme> scheme = SignatureScheme::ForMethod(method);
  if (!scheme) {
    LOG_ERROR << "Unsupported signature method " << method;
    return std::string();
  }

  StructGuard<BIO> bio(BIO_new_mem_buf(private_key_pem.data(), static_cast<int>(private_key_pem.size())), BIO_vfree);
  if (bio == nullptr) {
    throw std::runtime_error("BIO_new_mem_buf failed: " + OpensslError());
  }
  StructGuard<EVP_PKEY> pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
  if (pkey == nullptr) {
    LOG_ERROR << "Could not read private key: " << OpensslError();
    return std::string();
  }
  if (!scheme->FitsKey(pkey.get())) {
    LOG_ERROR << "Private key of type " << EVP_PKEY_get0_type_name(pkey.get()) << " can't sign with method "
              << method;
    return std::string();
  }

  StructGuard<EVP_MD_CTX> mdctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (mdctx == nullptr) {
    throw std::runtime_error("EVP_MD_CTX_new failed: " + OpensslError());
  }
  EVP_PKEY_CTX *pctx = nullptr;  // owned by mdctx
  if (EVP_DigestSignInit_ex(mdctx.get(), &pctx, DigestName(*scheme), nullptr, nullptr, pkey.get(), nullptr) != 1 ||
      !ConfigureContext(*scheme, pctx, true)) {
    LOG_ERROR << "Could not initialize signing with method " << method << ": " << OpensslError();
    return std::string();
  }

  const auto *msg = reinterpret_cast<const unsigned char *>(message.data());
  size_t sig_len = 0;
  if (EVP_DigestSign(mdctx.get(), nullptr, &sig_len, msg, message.size()) != 1) {
    LOG_ERROR << "Signing with method " << method << " failed: " << OpensslError();
    return std::string();
  }
  std::string signature(sig_len, '\0');
  if (EVP_DigestSign(mdctx.get(), reinterpret_cast<unsigned char *>(&signature[0]), &sig_len, msg, message.size()) !=
      1) {
    LOG_ERROR << "Signing with method " << method << " failed: " << OpensslError();
    return std::string();
  }
  signature.resize(sig_len);
  return signature;
}

TufPublicKey::TufPublicKey(std::shared_ptr<EVP_PKEY> pkey) : pkey_(std::move(pkey)) {
  unsigned char *der = nullptr;
  const int len = i2d_PUBKEY(pkey_.get(), &der);
  if (len <= 0) {
    throw std::runtime_error("i2d_PUBKEY failed: " + OpensslError());
  }
  der_.assign(reinterpret_cast<const char *>(der), static_cast<size_t>(len));
  OPENSSL_free(der);
}

std::optional<TufPublicKey> TufPublicKey::Parse(const std::string &keytype, const std::string &public_value) {
  const std::string keytype_lower = boost::algorithm::to_lower_copy(keytype);

  std::shared_ptr<EVP_PKEY> pkey;
  {
    StructGuard<BIO> bio(BIO_new_mem_buf(public_value.data(), static_cast<int>(public_value.size())), BIO_vfree);
    if (bio != nullptr) {
      pkey.reset(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr), EVP_PKEY_free);
    }
    ERR_clear_error();
  }

  if (pkey == nullptr && keytype_lower == "ed25519" && IsHexEd25519(public_value)) {
    // Raw Ed25519 key in hex, as TUF 1.0 specifies for "ed25519" keys. Kept on purpose, not a migration aid.
    const std::string raw = boost::algorithm::unhex(public_value);
    pkey.reset(EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr,
                                              reinterpret_cast<const unsigned char *>(raw.data()), raw.size()),
               EVP_PKEY_free);
    ERR_clear_error();
  }

  if (pkey == nullptr) {
    LOG_WARNING << "Could not parse public key of type " << keytype;
    return std::nullopt;
  }

  const KeytypeAlgorithm expected = AlgorithmForKeytype(keytype_lower);
  if (IsKnownKeyAlgorithm(expected.key_algorithm)) {
    if (EVP_PKEY_is_a(pkey.get(), expected.key_algorithm.c_str()) != 1 || !HasGroup(pkey.get(), expected.group)) {
      LOG_WARNING << "Public key does not match its keytype " << keytype << " (key is "
                  << EVP_PKEY_get0_type_name(pkey.get()) << "), ignoring it";
      return std::nullopt;
    }
  } else {
    LOG_WARNING << "Unknown keytype " << keytype << " for a key of type " << EVP_PKEY_get0_type_name(pkey.get())
                << "; signatures are checked against the key itself";
  }

  return TufPublicKey(std::move(pkey));
}

TufPublicKey::VerifyResult TufPublicKey::Verify(const std::string &method, const std::string &signature_b64,
                                                const std::string &message) const {
  const std::optional<SignatureScheme> scheme = SignatureScheme::ForMethod(method);
  if (!scheme) {
    return VerifyResult::kUnsupportedMethod;
  }

  EVP_PKEY *pkey = pkey_.get();
  if (!scheme->FitsKey(pkey)) {
    return VerifyResult::kMethodKeyMismatch;
  }

  std::string signature;
  try {
    signature = Utils::fromBase64(signature_b64);
  } catch (const std::exception &) {
    return VerifyResult::kInvalid;
  }

  StructGuard<EVP_MD_CTX> mdctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  if (mdctx == nullptr) {
    throw std::runtime_error("EVP_MD_CTX_new failed: " + OpensslError());
  }

  // The EVP_PKEY_CTX is owned by mdctx.
  EVP_PKEY_CTX *pctx = nullptr;
  if (EVP_DigestVerifyInit_ex(mdctx.get(), &pctx, DigestName(*scheme), nullptr, nullptr, pkey, nullptr) != 1 ||
      !ConfigureContext(*scheme, pctx, false)) {
    LOG_WARNING << "Could not initialize verification for method " << method << ": " << OpensslError();
    return VerifyResult::kInvalid;
  }

  const int rc = EVP_DigestVerify(mdctx.get(), reinterpret_cast<const unsigned char *>(signature.data()),
                                  signature.size(), reinterpret_cast<const unsigned char *>(message.data()),
                                  message.size());
  ERR_clear_error();
  return rc == 1 ? VerifyResult::kValid : VerifyResult::kInvalid;
}

std::string TufPublicKey::KeyId() const { return Crypto::sha256digestHex(der_); }
