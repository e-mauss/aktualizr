#include "crypto.h"

#include <array>
#include <iostream>
#include <random>
#include <optional>
#include <string>
#include <utility>

#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <boost/algorithm/hex.hpp>
#include <boost/algorithm/string.hpp>
#include <boost/algorithm/string/case_conv.hpp>
#include <boost/scoped_array.hpp>

#include "crypto/tufkey.h"
#include "libaktualizr/types.h"
#include "logging/logging.h"
#include "openssl_compat.h"
#include "utilities/utils.h"

#if !AKTUALIZR_OPENSSL_PRE_3
#include <openssl/provider.h>
#endif

PublicKey::PublicKey(const boost::filesystem::path &path)
    : value_(Utils::readFile(path)), type_(Crypto::IdentifyKeyType(value_)) {}

PublicKey::PublicKey(const Json::Value &uptane_json) {
  std::string keytype;
  std::string keyvalue;

  try {
    if (!uptane_json["keytype"].isString() || !uptane_json["keyval"].isObject() ||
        !uptane_json["keyval"]["public"].isString()) {
      type_ = KeyType::kUnknown;
      return;
    }
    keytype = uptane_json["keytype"].asString();
    keyvalue = uptane_json["keyval"]["public"].asString();
  } catch (const std::exception &ex) {
    LOG_ERROR << "Failed to initialize public key: " << ex.what();
    type_ = KeyType::kUnknown;
    return;
  }

  // The type comes from the key itself; a keytype that contradicts the key makes it unusable.
  const std::optional<TufPublicKey> key = TufPublicKey::Parse(keytype, keyvalue);
  type_ = key ? key->Type() : KeyType::kUnknown;
  value_ = keyvalue;
}

PublicKey::PublicKey(const std::string &value, KeyType type) : value_(value), type_(std::move(type)) {
  if (type_.IsKnown()) {
    const KeyType actual = Crypto::IdentifyKeyType(value_);
    // Raw (hex) Ed25519 keys can't be identified; RSA keys always can.
    if ((actual.IsKnown() || type_.IsRsa()) && actual != type_) {
      throw std::logic_error("Public key does not match key type " + type_.Name());
    }
  }
}

bool PublicKey::VerifySignature(const std::string &signature, const std::string &message) const {
  if (!type_.IsKnown()) {
    return false;
  }
  const std::optional<TufPublicKey> key = TufPublicKey::Parse(type_.TufKeytype(), value_);
  return key && key->Verify(type_.Method(), signature, message) == TufPublicKey::VerifyResult::kValid;
}

bool PublicKey::operator==(const PublicKey &rhs) const { return value_ == rhs.value_ && type_ == rhs.type_; }

Json::Value PublicKey::ToUptane() const {
  Json::Value res;
  res["keytype"] = type_.IsKnown() ? type_.TufKeytype() : std::string("unknown");
  res["keyval"]["public"] = value_;
  return res;
}

std::string PublicKey::KeyId() const {
  if (!type_.IsKnown()) {
    return std::string();
  }
  const std::optional<TufPublicKey> key = TufPublicKey::Parse(type_.TufKeytype(), value_);
  return key ? key->KeyId() : std::string();
}

namespace {
std::string EvpDigest(const char *name, const std::string &text) {
  std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
  unsigned int len = 0;
  if (EVP_Digest(text.data(), text.size(), md.data(), &len, EVP_get_digestbyname(name), nullptr) != 1) {
    throw std::runtime_error(std::string("EVP_Digest failed for ") + name);
  }
  return std::string(reinterpret_cast<char *>(md.data()), len);
}
}  // namespace

std::string Crypto::sha256digest(const std::string &text) { return EvpDigest("SHA256", text); }

std::string Crypto::sha256digestHex(const std::string &text) {
  return boost::algorithm::to_lower_copy(boost::algorithm::hex(sha256digest(text)));
}

std::string Crypto::sha512digest(const std::string &text) { return EvpDigest("SHA512", text); }

std::string Crypto::sha512digestHex(const std::string &text) {
  return boost::algorithm::to_lower_copy(boost::algorithm::hex(sha512digest(text)));
}

std::string Crypto::RSAPSSSign(ENGINE *engine, const std::string &private_key, const std::string &message) {
  StructGuard<EVP_PKEY> key(nullptr, EVP_PKEY_free);
  StructGuard<RSA> rsa(nullptr, RSA_free);
  if (engine != nullptr) {
    // TODO(OTA-2138): this call leaks memory somehow...
    key.reset(ENGINE_load_private_key(engine, private_key.c_str(), nullptr, nullptr));

    if (key == nullptr) {
      LOG_ERROR << "ENGINE_load_private_key failed with error " << ERR_error_string(ERR_get_error(), nullptr);
      return std::string();
    }

    rsa.reset(EVP_PKEY_get1_RSA(key.get()));
    if (rsa == nullptr) {
      LOG_ERROR << "EVP_PKEY_get1_RSA failed with error " << ERR_error_string(ERR_get_error(), nullptr);
      return std::string();
    }
  } else {
    StructGuard<BIO> bio(BIO_new_mem_buf(const_cast<char *>(private_key.c_str()), static_cast<int>(private_key.size())),
                         BIO_vfree);
    key.reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
    if (key != nullptr) {
      rsa.reset(EVP_PKEY_get1_RSA(key.get()));
    }

    if (rsa == nullptr) {
      LOG_ERROR << "PEM_read_bio_PrivateKey failed with error " << ERR_error_string(ERR_get_error(), nullptr);
      return std::string();
    }

#if AKTUALIZR_OPENSSL_PRE_11
    RSA_set_method(rsa.get(), RSA_PKCS1_SSLeay());
#else
    RSA_set_method(rsa.get(), RSA_PKCS1_OpenSSL());
#endif
  }

  const auto sign_size = static_cast<unsigned int>(RSA_size(rsa.get()));
  boost::scoped_array<unsigned char> EM(new unsigned char[sign_size]);
  boost::scoped_array<unsigned char> pSignature(new unsigned char[sign_size]);

  std::string digest = Crypto::sha256digest(message);
  int status = RSA_padding_add_PKCS1_PSS(rsa.get(), EM.get(), reinterpret_cast<const unsigned char *>(digest.c_str()),
                                         EVP_sha256(), -1 /* maximum salt length*/);
  if (status == 0) {
    LOG_ERROR << "RSA_padding_add_PKCS1_PSS failed with error " << ERR_error_string(ERR_get_error(), nullptr);
    return std::string();
  }

  /* perform digital signature */
  status = RSA_private_encrypt(RSA_size(rsa.get()), EM.get(), pSignature.get(), rsa.get(), RSA_NO_PADDING);
  if (status == -1) {
    LOG_ERROR << "RSA_private_encrypt failed with error " << ERR_error_string(ERR_get_error(), nullptr);
    return std::string();
  }
  std::string retval = std::string(reinterpret_cast<char *>(pSignature.get()), sign_size);
  return retval;
}

std::string Crypto::Sign(KeyType key_type, ENGINE *engine, const std::string &private_key, const std::string &message) {
  if (engine != nullptr) {
    if (!key_type.IsRsa()) {
      LOG_ERROR << "Only RSA keys are supported with PKCS#11";
      return std::string();
    }
    return Crypto::RSAPSSSign(engine, private_key, message);
  }
  return TufSign(key_type.Method(), private_key, message);
}

bool Crypto::parseP12(BIO *p12_bio, const std::string &p12_password, std::string *out_pkey, std::string *out_cert,
                      std::string *out_ca) {
#if AKTUALIZR_OPENSSL_PRE_11
  SSLeay_add_all_algorithms();
#endif
  StructGuard<PKCS12> p12(d2i_PKCS12_bio(p12_bio, nullptr), PKCS12_free);
  if (p12 == nullptr) {
    LOG_ERROR << "Could not read from " << p12_bio << " file pointer";
    return false;
  }

  // use a lambda here because sk_X509_pop_free is a macro
  auto stackx509_free = [](STACK_OF(X509) * stack) { sk_X509_pop_free(stack, X509_free); };

  StructGuard<EVP_PKEY> pkey(nullptr, EVP_PKEY_free);
  StructGuard<X509> x509_cert(nullptr, X509_free);
  StructGuard<STACK_OF(X509)> ca_certs(nullptr, stackx509_free);
  {
    EVP_PKEY *pk;
    X509 *x509c = nullptr;
    STACK_OF(X509) *cacs = nullptr;
    if (PKCS12_parse(p12.get(), p12_password.c_str(), &pk, &x509c, &cacs) == 0) {
      LOG_ERROR << "Could not parse file from " << p12_bio << " source pointer";
      return false;
    }
    pkey.reset(pk);
    x509_cert.reset(x509c);
    ca_certs.reset(cacs);
  }

  StructGuard<BIO> pkey_pem_sink(BIO_new(BIO_s_mem()), BIO_vfree);
  if (pkey_pem_sink == nullptr) {
    LOG_ERROR << "Could not open pkey buffer for writing";
    return false;
  }
  PEM_write_bio_PrivateKey(pkey_pem_sink.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr);

  char *pkey_buf;
  auto pkey_len = BIO_get_mem_data(pkey_pem_sink.get(), &pkey_buf);  // NOLINT(cppcoreguidelines-pro-type-cstyle-cast)
  *out_pkey = std::string(pkey_buf, static_cast<size_t>(pkey_len));

  char *cert_buf;
  size_t cert_len;
  StructGuard<BIO> cert_sink(BIO_new(BIO_s_mem()), BIO_vfree);
  if (cert_sink == nullptr) {
    LOG_ERROR << "Could not open certificate buffer for writing";
    return false;
  }
  PEM_write_bio_X509(cert_sink.get(), x509_cert.get());

  char *ca_buf;
  size_t ca_len;
  StructGuard<BIO> ca_sink(BIO_new(BIO_s_mem()), BIO_vfree);
  if (ca_sink == nullptr) {
    LOG_ERROR << "Could not open ca buffer for writing";
    return false;
  }
  X509 *ca_cert = nullptr;
  for (int i = 0; i < sk_X509_num(ca_certs.get()); i++) {
    ca_cert = sk_X509_value(ca_certs.get(), i);
    PEM_write_bio_X509(ca_sink.get(), ca_cert);
    PEM_write_bio_X509(cert_sink.get(), ca_cert);
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast)
  ca_len = static_cast<size_t>(BIO_get_mem_data(ca_sink.get(), &ca_buf));
  *out_ca = std::string(ca_buf, ca_len);

  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast)
  cert_len = static_cast<size_t>(BIO_get_mem_data(cert_sink.get(), &cert_buf));
  *out_cert = std::string(cert_buf, cert_len);

  return true;
}

std::string Crypto::extractSubjectCN(const std::string &cert) {
  StructGuard<BIO> bio(BIO_new_mem_buf(const_cast<char *>(cert.c_str()), static_cast<int>(cert.size())), BIO_vfree);
  StructGuard<X509> x(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
  if (x == nullptr) {
    throw std::runtime_error("Could not parse certificate");
  }

  int len = X509_NAME_get_text_by_NID(X509_get_subject_name(x.get()), NID_commonName, nullptr, 0);
  if (len < 0) {
    throw std::runtime_error("Could not get CN from certificate");
  }
  boost::scoped_array<char> buf(new char[len + 1]);  // NOLINT
  X509_NAME_get_text_by_NID(X509_get_subject_name(x.get()), NID_commonName, buf.get(), len + 1);
  return std::string(buf.get());
}

StructGuard<EVP_PKEY> Crypto::generateKeyPairEVP(KeyType key_type) {
  EVP_PKEY *pkey = nullptr;
  if (key_type.IsRsa()) {
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<size_t>(key_type.RsaBits()));
  } else if (key_type == KeyType::FromName("ECPRIME256V1")) {
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256");
  } else if (key_type.IsKnown()) {
    pkey = EVP_PKEY_Q_keygen(nullptr, nullptr, key_type.Name().c_str());
  }
  if (pkey == nullptr) {
    LOG_ERROR << "Could not generate a key of type " << key_type << ": " << ERR_error_string(ERR_get_error(), nullptr);
    ERR_clear_error();
  }
  return {pkey, EVP_PKEY_free};
}

StructGuard<EVP_PKEY> Crypto::generateRSAKeyPairEVP(const int bits) {
  if (bits < 31) {  // sic!
    throw std::runtime_error("RSA key size can't be smaller than 31 bits");
  }

  int ret = RAND_status();
  if (ret != 1) { /* random generator has NOT been seeded with enough data */
    ret = RAND_poll();
    if (ret != 1) { /* seed data was NOT generated */
      throw std::runtime_error("Random generator has not been sufficiently seeded.");
    }
  }

  /* exponent - RSA_F4 is defined as 0x10001L */
  StructGuard<BIGNUM> bne(BN_new(), BN_free);
  if (BN_set_word(bne.get(), RSA_F4) != 1) {
    throw std::runtime_error(std::string("BN_set_word failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  StructGuard<RSA> rsa(RSA_new(), RSA_free);
  if (RSA_generate_key_ex(rsa.get(), bits, bne.get(), nullptr) != 1) {
    throw std::runtime_error(std::string("RSA_generate_key_ex failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  StructGuard<EVP_PKEY> pkey(EVP_PKEY_new(), EVP_PKEY_free);
  if (pkey.get() == nullptr) {
    throw std::runtime_error(std::string("EVP_PKEY_new failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  // release the rsa pointer here, pkey is the new owner
  if (!EVP_PKEY_assign_RSA(pkey.get(), rsa.release())) {  // NOLINT(cppcoreguidelines-pro-type-cstyle-cast)
    throw std::runtime_error(std::string("EVP_PKEY_assign_RSA failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }
  return pkey;
}

bool Crypto::generateKeyPair(KeyType key_type, std::string *public_key, std::string *private_key) {
  if (!SignatureScheme::ForMethod(key_type.Method())) {
    LOG_ERROR << "Key type " << key_type << " can't be used for signatures (method " << key_type.Method()
              << " is not available)";
    return false;
  }
  StructGuard<EVP_PKEY> pkey = generateKeyPairEVP(key_type);
  if (pkey == nullptr) {
    return false;
  }

  auto to_string = [](BIO *bio) {
    char *buf = nullptr;
    const auto len = BIO_get_mem_data(bio, &buf);  // NOLINT(cppcoreguidelines-pro-type-cstyle-cast)
    return std::string(buf, static_cast<size_t>(len));
  };
  StructGuard<BIO> pub_sink(BIO_new(BIO_s_mem()), BIO_vfree);
  StructGuard<BIO> priv_sink(BIO_new(BIO_s_mem()), BIO_vfree);
  if (pub_sink == nullptr || priv_sink == nullptr || PEM_write_bio_PUBKEY(pub_sink.get(), pkey.get()) != 1 ||
      PEM_write_bio_PrivateKey(priv_sink.get(), pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1) {
    LOG_ERROR << "Could not encode generated key: " << ERR_error_string(ERR_get_error(), nullptr);
    ERR_clear_error();
    return false;
  }
  *public_key = to_string(pub_sink.get());
  *private_key = to_string(priv_sink.get());
  return true;
}

KeyType Crypto::IdentifyKeyType(const std::string &public_key_pem) { return KeyTypeOfPem(public_key_pem); }

StructGuard<X509> Crypto::generateCert(const int rsa_bits, const int cert_days, const std::string &cert_c,
                                       const std::string &cert_st, const std::string &cert_o,
                                       const std::string &cert_cn, bool self_sign) {
  // create certificate
  StructGuard<X509> certificate(X509_new(), X509_free);
  if (certificate.get() == nullptr) {
    throw std::runtime_error(std::string("X509_new failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  X509_set_version(certificate.get(), 2);  // X509v3

  {
    std::random_device urandom;
    std::uniform_int_distribution<> serial_dist(0, (1UL << 20) - 1);
    ASN1_INTEGER_set(X509_get_serialNumber(certificate.get()), serial_dist(urandom));
  }

  // create and set certificate subject name
  StructGuard<X509_NAME> subj(X509_NAME_new(), X509_NAME_free);
  if (subj.get() == nullptr) {
    throw std::runtime_error(std::string("X509_NAME_new failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  if (!cert_c.empty()) {
    if (X509_NAME_add_entry_by_txt(subj.get(), "C", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char *>(cert_c.c_str()), -1, -1, 0) == 0) {
      throw std::runtime_error(std::string("X509_NAME_add_entry_by_txt failed: ") +
                               ERR_error_string(ERR_get_error(), nullptr));
    }
  }

  if (!cert_st.empty()) {
    if (X509_NAME_add_entry_by_txt(subj.get(), "ST", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char *>(cert_st.c_str()), -1, -1, 0) == 0) {
      throw std::runtime_error(std::string("X509_NAME_add_entry_by_txt failed: ") +
                               ERR_error_string(ERR_get_error(), nullptr));
    }
  }

  if (!cert_o.empty()) {
    if (X509_NAME_add_entry_by_txt(subj.get(), "O", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char *>(cert_o.c_str()), -1, -1, 0) == 0) {
      throw std::runtime_error(std::string("X509_NAME_add_entry_by_txt failed: ") +
                               ERR_error_string(ERR_get_error(), nullptr));
    }
  }

  assert(!cert_cn.empty());
  if (X509_NAME_add_entry_by_txt(subj.get(), "CN", MBSTRING_ASC,
                                 reinterpret_cast<const unsigned char *>(cert_cn.c_str()), -1, -1, 0) == 0) {
    throw std::runtime_error(std::string("X509_NAME_add_entry_by_txt failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }

  if (X509_set_subject_name(certificate.get(), subj.get()) == 0) {
    throw std::runtime_error(std::string("X509_set_subject_name failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }

  // create and set key.
  StructGuard<EVP_PKEY> certificate_pkey(Crypto::generateRSAKeyPairEVP(rsa_bits));

  if (X509_set_pubkey(certificate.get(), certificate_pkey.get()) == 0) {
    throw std::runtime_error(std::string("X509_set_pubkey failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  //    set validity period
  if (X509_gmtime_adj(X509_get_notBefore(certificate.get()), 0) == nullptr) {
    throw std::runtime_error(std::string("X509_gmtime_adj failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  if (X509_gmtime_adj(X509_get_notAfter(certificate.get()), 60L * 60L * 24L * cert_days) == nullptr) {
    throw std::runtime_error(std::string("X509_gmtime_adj failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  // self-sign
  if (self_sign) {
    const EVP_MD *cert_digest = EVP_sha256();
    if (X509_sign(certificate.get(), certificate_pkey.get(), cert_digest) == 0) {
      throw std::runtime_error(std::string("X509_sign failed: ") + ERR_error_string(ERR_get_error(), nullptr));
    }
    LOG_INFO << "Successfully self-signed the generated certificate. This should not be used in production!";
  }

  return certificate;
}

void Crypto::signCert(const std::string &cacert_path, const std::string &capkey_path, X509 *const certificate) {
  // read CA certificate
  std::string cacert_contents = Utils::readFile(cacert_path);
  StructGuard<BIO> bio_in_cacert(BIO_new_mem_buf(cacert_contents.c_str(), static_cast<int>(cacert_contents.size())),
                                 BIO_free_all);
  StructGuard<X509> ca_certificate(PEM_read_bio_X509(bio_in_cacert.get(), nullptr, nullptr, nullptr), X509_free);
  if (ca_certificate.get() == nullptr) {
    throw std::runtime_error(std::string("Reading CA certificate failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }

  // read CA private key
  std::string capkey_contents = Utils::readFile(capkey_path);
  StructGuard<BIO> bio_in_capkey(BIO_new_mem_buf(capkey_contents.c_str(), static_cast<int>(capkey_contents.size())),
                                 BIO_free_all);
  StructGuard<EVP_PKEY> ca_privkey(PEM_read_bio_PrivateKey(bio_in_capkey.get(), nullptr, nullptr, nullptr),
                                   EVP_PKEY_free);
  if (ca_privkey.get() == nullptr) {
    throw std::runtime_error(std::string("PEM_read_bio_PrivateKey failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }

  // set issuer name
  X509_NAME *ca_subj = X509_get_subject_name(ca_certificate.get());
  if (ca_subj == nullptr) {
    throw std::runtime_error(std::string("X509_get_subject_name failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }

  if (X509_set_issuer_name(certificate, ca_subj) == 0) {
    throw std::runtime_error(std::string("X509_set_issuer_name failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  // sign
  const EVP_MD *cert_digest = EVP_sha256();
  if (X509_sign(certificate, ca_privkey.get(), cert_digest) == 0) {
    throw std::runtime_error(std::string("X509_sign failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }
}

void Crypto::serializeCert(std::string *pkey, std::string *cert, X509 *const certificate) {
  // serialize private key
  char *privkey_buf;
  StructGuard<BIO> privkey_file(BIO_new(BIO_s_mem()), BIO_vfree);
  if (privkey_file == nullptr) {
    throw std::runtime_error(std::string("BIO_new failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  StructGuard<EVP_PKEY> certificate_pkey(X509_get_pubkey(certificate), EVP_PKEY_free);
  if (certificate_pkey == nullptr) {
    throw std::runtime_error(std::string("X509_get_pubkey failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  StructGuard<RSA> certificate_rsa(EVP_PKEY_get1_RSA(certificate_pkey.get()), RSA_free);
  if (certificate_rsa == nullptr) {
    throw std::runtime_error(std::string("EVP_PKEY_get1_RSA failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }

  int ret =
      PEM_write_bio_RSAPrivateKey(privkey_file.get(), certificate_rsa.get(), nullptr, nullptr, 0, nullptr, nullptr);
  if (ret == 0) {
    throw std::runtime_error(std::string("PEM_write_RSAPrivateKey failed: ") +
                             ERR_error_string(ERR_get_error(), nullptr));
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast)
  auto privkey_len = BIO_get_mem_data(privkey_file.get(), &privkey_buf);
  *pkey = std::string(privkey_buf, static_cast<size_t>(privkey_len));

  // serialize certificate
  char *cert_buf;
  StructGuard<BIO> cert_file(BIO_new(BIO_s_mem()), BIO_vfree);
  if (cert_file == nullptr) {
    throw std::runtime_error(std::string("BIO_new failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }
  ret = PEM_write_bio_X509(cert_file.get(), certificate);
  if (ret == 0) {
    throw std::runtime_error(std::string("PEM_write_bio_X509 failed: ") + ERR_error_string(ERR_get_error(), nullptr));
  }
  // NOLINTNEXTLINE(cppcoreguidelines-pro-type-cstyle-cast)
  auto cert_len = BIO_get_mem_data(cert_file.get(), &cert_buf);
  *cert = std::string(cert_buf, static_cast<size_t>(cert_len));
}

MultiPartHasher::Ptr MultiPartHasher::create(Hash::Type hash_type) {
  switch (hash_type) {
    case Hash::Type::kSha256: {
      return std::make_shared<MultiPartSHA256Hasher>();
    }
    case Hash::Type::kSha512: {
      return std::make_shared<MultiPartSHA512Hasher>();
    }
    default: {
      LOG_ERROR << "Unsupported type of hashing: " << Hash::TypeString(hash_type);
      return nullptr;
    }
  }
}

MultiPartEvpHasher::MultiPartEvpHasher(const char *digest_name, Hash::Type hash_type)
    : md_(EVP_get_digestbyname(digest_name)), hash_type_(hash_type), ctx_(EVP_MD_CTX_new(), EVP_MD_CTX_free) {
  if (md_ == nullptr || ctx_ == nullptr) {
    throw std::runtime_error(std::string("Could not create hasher for ") + digest_name);
  }
  reset();
}

void MultiPartEvpHasher::update(const unsigned char *part, uint64_t size) {
  if (EVP_DigestUpdate(ctx_.get(), part, size) != 1) {
    throw std::runtime_error("EVP_DigestUpdate failed");
  }
}

void MultiPartEvpHasher::reset() {
  if (EVP_DigestInit_ex(ctx_.get(), md_, nullptr) != 1) {
    throw std::runtime_error("EVP_DigestInit_ex failed");
  }
}

std::string MultiPartEvpHasher::getHexDigest() {
  // Finalize a copy, so the digest can be read more than once and hashing can go on.
  StructGuard<EVP_MD_CTX> copy(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  std::array<unsigned char, EVP_MAX_MD_SIZE> md{};
  unsigned int len = 0;
  if (copy == nullptr || EVP_MD_CTX_copy_ex(copy.get(), ctx_.get()) != 1 ||
      EVP_DigestFinal_ex(copy.get(), md.data(), &len) != 1) {
    throw std::runtime_error("EVP_DigestFinal_ex failed");
  }
  return boost::algorithm::hex(std::string(reinterpret_cast<char *>(md.data()), len));
}

Hash Hash::generate(Type type, const std::string &data) {
  std::string hash;

  switch (type) {
    case Type::kSha256: {
      hash = boost::algorithm::hex(Crypto::sha256digest(data));
      break;
    }
    case Type::kSha512: {
      hash = boost::algorithm::hex(Crypto::sha512digest(data));
      break;
    }
    default: {
      throw std::invalid_argument("Unsupported hash type");
    }
  }

  return Hash(type, hash);
}

Hash::Hash(const std::string &type, const std::string &hash) : hash_(boost::algorithm::to_upper_copy(hash)) {
  if (type == "sha512") {
    type_ = Hash::Type::kSha512;
  } else if (type == "sha256") {
    type_ = Hash::Type::kSha256;
  } else {
    type_ = Hash::Type::kUnknownAlgorithm;
  }
}

Hash::Hash(Type type, const std::string &hash) : type_(type), hash_(boost::algorithm::to_upper_copy(hash)) {}

bool Hash::operator==(const Hash &other) const { return type_ == other.type_ && hash_ == other.hash_; }

std::string Hash::TypeString(Type type) {
  switch (type) {
    case Type::kSha256:
      return "sha256";
    case Type::kSha512:
      return "sha512";
    default:
      return "unknown";
  }
}

std::string Hash::TypeString() const { return TypeString(type_); }

Hash::Type Hash::type() const { return type_; }

std::ostream &operator<<(std::ostream &os, const Hash &h) {
  os << "Hash: " << h.hash_;
  return os;
}

class CryptoOpenSSlInit {
 public:
  // NOLINTNEXTLINE(hicpp-use-equals-default,modernize-use-equals-default)
  CryptoOpenSSlInit() {
#if !AKTUALIZR_OPENSSL_PRE_3
    OSSL_PROVIDER *legacy = OSSL_PROVIDER_try_load(nullptr, "legacy", 1);
    if (legacy == nullptr) {
      std::cout << "Warning: could not load 'legacy' OpenSSL provider";
    }
    OSSL_PROVIDER *default_p = OSSL_PROVIDER_try_load(nullptr, "default", 1);
    if (default_p == nullptr) {
      std::cout << "Warning: could not load 'default' OpenSSL provider";
    }
#endif
  }
};

CryptoOpenSSlInit const CryptoIniter{};
