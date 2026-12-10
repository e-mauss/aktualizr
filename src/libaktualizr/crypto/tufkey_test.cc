#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <memory>
#include <string>

#include <boost/algorithm/hex.hpp>
#include <boost/algorithm/string/case_conv.hpp>

#include "crypto/crypto.h"
#include "crypto/tufkey.h"
#include "utilities/utils.h"

namespace {

using Result = TufPublicKey::VerifyResult;
using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

const std::string kMessage = R"({"_type":"Root","version":1})";

PkeyPtr Generate(const char *type) { return PkeyPtr(EVP_PKEY_Q_keygen(nullptr, nullptr, type), EVP_PKEY_free); }
PkeyPtr GenerateRsa(size_t bits) {
  return PkeyPtr(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", bits), EVP_PKEY_free);
}
PkeyPtr GenerateEc(const char *curve) {
  return PkeyPtr(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", curve), EVP_PKEY_free);
}

std::string PublicPem(EVP_PKEY *pkey) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
  EXPECT_EQ(PEM_write_bio_PUBKEY(bio.get(), pkey), 1);
  char *data = nullptr;
  const long len = BIO_get_mem_data(bio.get(), &data);  // NOLINT(google-runtime-int)
  return std::string(data, static_cast<size_t>(len));
}

// Signs like the server does for the given parameters; returns base64.
std::string Sign(EVP_PKEY *pkey, const char *digest, bool rsa_pss = false, const std::string &message = kMessage) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  EVP_PKEY_CTX *pctx = nullptr;
  EXPECT_EQ(EVP_DigestSignInit_ex(ctx.get(), &pctx, digest, nullptr, nullptr, pkey, nullptr), 1);
  if (rsa_pss) {
    EXPECT_EQ(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING), 1);
    EXPECT_EQ(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST), 1);
  }
  size_t len = 0;
  const auto *msg = reinterpret_cast<const unsigned char *>(message.data());
  EXPECT_EQ(EVP_DigestSign(ctx.get(), nullptr, &len, msg, message.size()), 1);
  std::string sig(len, '\0');
  EXPECT_EQ(EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char *>(&sig[0]), &len, msg, message.size()), 1);
  sig.resize(len);
  return Utils::toBase64(sig);
}

TufPublicKey Parse(const std::string &keytype, EVP_PKEY *pkey) {
  auto key = TufPublicKey::Parse(keytype, PublicPem(pkey));
  EXPECT_TRUE(key.has_value());
  return *key;
}

}  // namespace

TEST(TufPublicKey, Ed25519Pem) {
  auto pkey = Generate("ED25519");
  TufPublicKey key = Parse("ED25519", pkey.get());
  EXPECT_EQ(key.Verify("ed25519", Sign(pkey.get(), nullptr), kMessage), Result::kValid);
  EXPECT_EQ(key.Verify("ED25519", Sign(pkey.get(), nullptr), kMessage), Result::kValid);
}

/* Raw hex Ed25519 keys are still accepted and get the same key ID as their PEM form. */
TEST(TufPublicKey, Ed25519HexHasSameKeyIdAsPem) {
  auto pkey = Generate("ED25519");
  std::string raw(32, '\0');
  size_t len = raw.size();
  ASSERT_EQ(EVP_PKEY_get_raw_public_key(pkey.get(), reinterpret_cast<unsigned char *>(&raw[0]), &len), 1);
  const std::string hex = boost::algorithm::to_lower_copy(boost::algorithm::hex(raw));

  auto from_hex = TufPublicKey::Parse("ed25519", hex);
  ASSERT_TRUE(from_hex.has_value());
  TufPublicKey from_pem = Parse("ed25519", pkey.get());
  EXPECT_EQ(*from_hex, from_pem);
  EXPECT_EQ(from_hex->KeyId(), from_pem.KeyId());
  EXPECT_EQ(from_hex->Verify("ed25519", Sign(pkey.get(), nullptr), kMessage), Result::kValid);
}

/* Hex is only accepted for Ed25519. */
TEST(TufPublicKey, HexOnlyForEd25519) {
  EXPECT_FALSE(TufPublicKey::Parse("ML-DSA-65", std::string(64, 'a')).has_value());
}

/* The key ID is the SHA-256 of the DER-encoded SubjectPublicKeyInfo (workspace ADR 0001). */
TEST(TufPublicKey, KeyIdIsSha256OfDer) {
  auto pkey = Generate("ED25519");
  TufPublicKey key = Parse("ED25519", pkey.get());
  unsigned char *der = nullptr;
  const int len = i2d_PUBKEY(pkey.get(), &der);
  ASSERT_GT(len, 0);
  const std::string der_str(reinterpret_cast<char *>(der), static_cast<size_t>(len));
  OPENSSL_free(der);
  EXPECT_EQ(key.Der(), der_str);
  EXPECT_EQ(key.KeyId(), Crypto::sha256digestHex(der_str));
}

TEST(TufPublicKey, RsaPssBothMethodNames) {
  auto pkey = GenerateRsa(2048);
  TufPublicKey key = Parse("RSA", pkey.get());
  const std::string sig = Sign(pkey.get(), "SHA256", true);
  EXPECT_EQ(key.Verify("rsassa-pss-sha256", sig, kMessage), Result::kValid);
  EXPECT_EQ(key.Verify("rsassa-pss", sig, kMessage), Result::kValid);
}

TEST(TufPublicKey, RsaTooSmall) {
  auto pkey = GenerateRsa(1024);
  TufPublicKey key = Parse("RSA", pkey.get());
  EXPECT_EQ(key.Verify("rsassa-pss-sha256", Sign(pkey.get(), "SHA256", true), kMessage), Result::kMethodKeyMismatch);
}

/* ecPrime256v1 uses SHA-512 like ota-tuf; ecdsa-sha2-nistp256 uses SHA-256. */
TEST(TufPublicKey, EcdsaP256Digests) {
  auto pkey = GenerateEc("P-256");
  TufPublicKey key = Parse("ECPRIME256V1", pkey.get());
  const std::string sig512 = Sign(pkey.get(), "SHA512");
  const std::string sig256 = Sign(pkey.get(), "SHA256");
  EXPECT_EQ(key.Verify("ecPrime256v1", sig512, kMessage), Result::kValid);
  EXPECT_EQ(key.Verify("ecdsa-sha2-nistp256", sig256, kMessage), Result::kValid);
  EXPECT_EQ(key.Verify("ecPrime256v1", sig256, kMessage), Result::kInvalid);
}

TEST(TufPublicKey, EcdsaWrongCurve) {
  auto pkey = GenerateEc("P-384");
  EXPECT_FALSE(TufPublicKey::Parse("ECPRIME256V1", PublicPem(pkey.get())).has_value());
  auto key = TufPublicKey::Parse("EC", PublicPem(pkey.get()));
  ASSERT_TRUE(key.has_value());
  EXPECT_EQ(key->Verify("ecPrime256v1", Sign(pkey.get(), "SHA512"), kMessage), Result::kMethodKeyMismatch);
}

TEST(TufPublicKey, MlDsa65) {
  auto pkey = Generate("ML-DSA-65");
  if (pkey == nullptr) {
    GTEST_SKIP() << "OpenSSL without ML-DSA (needs 3.5 or later)";
  }
  TufPublicKey key = Parse("ML-DSA-65", pkey.get());
  const std::string sig = Sign(pkey.get(), nullptr);
  EXPECT_EQ(key.Verify("ml-dsa-65", sig, kMessage), Result::kValid);
  EXPECT_EQ(key.Verify("ml-dsa-65", sig, kMessage + " "), Result::kInvalid);
  EXPECT_EQ(key.Verify("ml-dsa-44", sig, kMessage), Result::kMethodKeyMismatch);
}

TEST(TufPublicKey, MethodDoesNotMatchKey) {
  auto pkey = Generate("ED25519");
  TufPublicKey key = Parse("ED25519", pkey.get());
  EXPECT_EQ(key.Verify("rsassa-pss-sha256", Sign(pkey.get(), nullptr), kMessage), Result::kMethodKeyMismatch);
}

TEST(TufPublicKey, UnsupportedMethod) {
  auto pkey = Generate("ED25519");
  TufPublicKey key = Parse("ED25519", pkey.get());
  EXPECT_EQ(key.Verify("foo-dsa-42", Sign(pkey.get(), nullptr), kMessage), Result::kUnsupportedMethod);
  EXPECT_EQ(key.Verify("", Sign(pkey.get(), nullptr), kMessage), Result::kUnsupportedMethod);
}

TEST(TufPublicKey, CorruptedSignature) {
  auto pkey = Generate("ED25519");
  TufPublicKey key = Parse("ED25519", pkey.get());
  std::string sig = Utils::fromBase64(Sign(pkey.get(), nullptr));
  sig[0] = static_cast<char>(sig[0] ^ 1);
  EXPECT_EQ(key.Verify("ed25519", Utils::toBase64(sig), kMessage), Result::kInvalid);
  EXPECT_EQ(key.Verify("ed25519", "this is not base64!", kMessage), Result::kInvalid);
  EXPECT_EQ(key.Verify("ed25519", "", kMessage), Result::kInvalid);
}

TEST(TufPublicKey, GarbageKey) {
  EXPECT_FALSE(TufPublicKey::Parse("ED25519", "not a key").has_value());
  EXPECT_FALSE(TufPublicKey::Parse("RSA", "").has_value());
}

/* A keytype that names a known algorithm must match the key. */
TEST(TufPublicKey, KeytypeContradictsKey) {
  auto pkey = Generate("ED25519");
  EXPECT_FALSE(TufPublicKey::Parse("RSA", PublicPem(pkey.get())).has_value());
  EXPECT_FALSE(TufPublicKey::Parse("ML-DSA-65", PublicPem(pkey.get())).has_value());
}

/* An unknown keytype is tolerated; the key itself decides what it can verify. */
TEST(TufPublicKey, UnknownKeytypeTolerated) {
  auto pkey = Generate("ED25519");
  auto key = TufPublicKey::Parse("FOO-DSA", PublicPem(pkey.get()));
  ASSERT_TRUE(key.has_value());
  EXPECT_EQ(key->Verify("ed25519", Sign(pkey.get(), nullptr), kMessage), Result::kValid);
}

#ifndef __NO_MAIN__
int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
#endif
