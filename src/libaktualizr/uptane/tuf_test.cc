#include <gtest/gtest.h>

#include <map>
#include <vector>

#include <json/json.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "crypto/tufkey.h"
#include "logging/logging.h"
#include "uptane/exceptions.h"
#include "uptane/tuf.h"
#include "utilities/utils.h"

/* Validate Root metadata. */
TEST(Root, RootValidates) {
  Json::Value initial_root = Utils::parseJSONFile("tests/tuf/sample1/root.json");
  LOG_INFO << "Root is:" << initial_root;

  Uptane::Root root1(Uptane::Root::Policy::kAcceptAll);
  Uptane::Root root(Uptane::RepositoryType::Director(), initial_root, root1);

  EXPECT_NO_THROW(Uptane::Root(Uptane::RepositoryType::Director(), initial_root, root));
}

/* Throw an exception if Root metadata is unsigned. */
TEST(Root, RootJsonNoKeys) {
  Uptane::Root root1(Uptane::Root::Policy::kAcceptAll);
  Json::Value initial_root = Utils::parseJSONFile("tests/tuf/sample1/root.json");
  initial_root["signed"].removeMember("keys");
  EXPECT_THROW(Uptane::Root(Uptane::RepositoryType::Director(), initial_root, root1), Uptane::InvalidMetadata);
}

/**
 * For offline updates we want to include more keys in root.json. Check that it
 * is OK for root.json to contain keys types we don't know about.
 * */
TEST(Root, ExtraKeysOk) {
  Uptane::Root root1(Uptane::Root::Policy::kAcceptAll);
  Json::Value initial_root = Utils::parseJSONFile("tests/tuf/root-with-extra-keys.json");
  Uptane::Root root(Uptane::RepositoryType::Director(), initial_root, root1);
  EXPECT_NO_THROW(Uptane::Root(Uptane::RepositoryType::Director(), initial_root, root));
}

/* Throw an exception if Root metadata has no roles. */
TEST(Root, RootJsonNoRoles) {
  Uptane::Root root1(Uptane::Root::Policy::kAcceptAll);
  Json::Value initial_root = Utils::parseJSONFile("tests/tuf/sample1/root.json");
  initial_root["signed"].removeMember("roles");
  EXPECT_THROW(Uptane::Root(Uptane::RepositoryType::Director(), initial_root, root1), Uptane::InvalidMetadata);
}

/**
 * Check that a root.json that uses "method": "rsassa-pss-sha256" validates correctly
 */
TEST(Root, RootJsonRsassaPssSha256) {
  Uptane::Root root1(Uptane::Root::Policy::kAcceptAll);
  Json::Value initial_root = Utils::parseJSONFile("tests/tuf/rsassa-pss-sha256/root.json");
  LOG_INFO << "Root is:" << initial_root;

  Uptane::Root root(Uptane::RepositoryType::Director(), initial_root, root1);
  EXPECT_NO_THROW(Uptane::Root(Uptane::RepositoryType::Director(), initial_root, root));
}

/* Validate TUF roles. */
TEST(Role, ValidateRoles) {
  Uptane::Role root = Uptane::Role::Root();
  EXPECT_EQ(root.ToInt(), 0);
  EXPECT_EQ(root.ToString(), "root");
  EXPECT_EQ(root.IsDelegation(), false);

  Uptane::Role snapshot = Uptane::Role::Snapshot();
  EXPECT_EQ(snapshot.ToInt(), 1);
  EXPECT_EQ(snapshot.ToString(), "snapshot");
  EXPECT_EQ(snapshot.IsDelegation(), false);

  Uptane::Role targets = Uptane::Role::Targets();
  EXPECT_EQ(targets.ToInt(), 2);
  EXPECT_EQ(targets.ToString(), "targets");
  EXPECT_EQ(targets.IsDelegation(), false);

  Uptane::Role timestamp = Uptane::Role::Timestamp();
  EXPECT_EQ(timestamp.ToInt(), 3);
  EXPECT_EQ(timestamp.ToString(), "timestamp");
  EXPECT_EQ(timestamp.IsDelegation(), false);
}

/* Delegated roles have custom names. */
TEST(Role, ValidDelegationName) {
  Uptane::Role delegated = Uptane::Role::Delegation("whatever");
  EXPECT_EQ(delegated.ToString(), "whatever");
  EXPECT_EQ(delegated.IsDelegation(), true);
}

/* Reject delegated role names that are identical to reserved role names. */
TEST(Role, InvalidDelegationName) {
  EXPECT_THROW(Uptane::Role::Delegation("root"), Uptane::Exception);
  EXPECT_THROW(Uptane::Role::Delegation("snapshot"), Uptane::Exception);
  EXPECT_THROW(Uptane::Role::Delegation("targets"), Uptane::Exception);
  EXPECT_THROW(Uptane::Role::Delegation("timestamp"), Uptane::Exception);
}

Json::Value generateTarget(const std::string& hash, const int length) {
  Json::Value target;
  Json::Value hashes;
  hashes["sha256"] = hash;
  target["hashes"] = hashes;
  target["length"] = length;
  return target;
}

Json::Value generateDirectorTarget(const std::string& hash, const int length, const Uptane::EcuMap& ecu_map) {
  Json::Value target = generateTarget(hash, length);
  Json::Value custom;
  Json::Value ecus;
  for (auto it = ecu_map.cbegin(); it != ecu_map.cend(); ++it) {
    Json::Value current;
    current["hardwareId"] = it->second.ToString();
    ecus[it->first.ToString()] = current;
  }
  custom["ecuIdentifiers"] = ecus;
  target["custom"] = custom;
  return target;
}

Json::Value generateImageTarget(const std::string& hash, const int length,
                                const std::vector<Uptane::HardwareIdentifier>& hardwareIds) {
  Json::Value target = generateTarget(hash, length);
  Json::Value custom;
  Json::Value hwids;
  for (Json::Value::ArrayIndex i = 0; i < hardwareIds.size(); ++i) {
    hwids[i] = hardwareIds[i].ToString();
  }
  custom["hardwareIds"] = hwids;
  target["custom"] = custom;
  return target;
}

/* Equivalent metadata generated by both repos should match. */
TEST(Target, Match) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_TRUE(target1.MatchTarget(target2));
  EXPECT_TRUE(target2.MatchTarget(target1));
}

/* Two Target objects created by the Director should match. */
TEST(Target, MatchDirector) {
  Uptane::HardwareIdentifier hwid("first-test");
  Uptane::HardwareIdentifier hwid2("second-test");
  Uptane::EcuMap ecu_map;
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  ecu_map.insert({Uptane::EcuSerial("serial2"), hwid2});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  EXPECT_TRUE(target1.MatchTarget(target2));
  EXPECT_TRUE(target2.MatchTarget(target1));
}

/* Two Target objects created by the Image repo should match. */
TEST(Target, MatchImages) {
  Uptane::HardwareIdentifier hwid("first-test");
  Uptane::HardwareIdentifier hwid2("second-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  hardwareIds.emplace_back(hwid);
  hardwareIds.emplace_back(hwid2);
  Uptane::Target target1("abc", generateImageTarget("hash_good", 739, hardwareIds));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_TRUE(target1.MatchTarget(target2));
  EXPECT_TRUE(target2.MatchTarget(target1));
}

/* Extra hardware IDs in the Image Target metadata should still match. */
TEST(Target, MatchExtraHwId) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  hardwareIds.emplace_back(Uptane::HardwareIdentifier("extra"));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_TRUE(target1.MatchTarget(target2));
  EXPECT_TRUE(target2.MatchTarget(target1));
}

/* Multiple ECUs should still match. */
TEST(Target, MatchTwo) {
  Uptane::HardwareIdentifier hwid("first-test");
  Uptane::HardwareIdentifier hwid2("second-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  hardwareIds.emplace_back(hwid2);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  ecu_map.insert({Uptane::EcuSerial("serial2"), hwid2});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_TRUE(target1.MatchTarget(target2));
  EXPECT_TRUE(target2.MatchTarget(target1));
}

/* Reject inconsistent sets of multiple hardware IDs. */
TEST(Target, MultipleHwIdMismatch) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  hardwareIds.emplace_back(hwid);
  hardwareIds.emplace_back(Uptane::HardwareIdentifier("extra"));
  Uptane::Target target1("abc", generateImageTarget("hash_good", 739, hardwareIds));
  hardwareIds.emplace_back(Uptane::HardwareIdentifier("extra2"));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* Reject a missing hardware ID. */
TEST(Target, MissingHwId) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  hardwareIds.clear();
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* Reject mismatched filenames. */
TEST(Target, FilenameMismatch) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("xyz", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* Reject mismatched lengths. */
TEST(Target, LengthMismatch) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("abc", generateImageTarget("hash_good", 1, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* Reject mismatched hardware IDs. */
TEST(Target, HardwareIdMismatch) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  hardwareIds[0] = Uptane::HardwareIdentifier("alt-test");
  Uptane::Target target2("abc", generateImageTarget("hash_good", 739, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* Reject mismatched hashes. */
TEST(Target, HashMismatch) {
  Uptane::HardwareIdentifier hwid("fake-test");
  std::vector<Uptane::HardwareIdentifier> hardwareIds;
  Uptane::EcuMap ecu_map;
  hardwareIds.emplace_back(hwid);
  ecu_map.insert({Uptane::EcuSerial("serial"), hwid});
  Uptane::Target target1("abc", generateDirectorTarget("hash_good", 739, ecu_map));
  Uptane::Target target2("abc", generateImageTarget("hash_bad", 739, hardwareIds));
  EXPECT_FALSE(target1.MatchTarget(target2));
  EXPECT_FALSE(target2.MatchTarget(target1));
}

/* RepositoryType roundtrips via a string, and has the name we expect */
TEST(RepositoryType, StringRoundTrip) {
  auto d = Uptane::RepositoryType::Director();
  EXPECT_EQ(Uptane::RepositoryType(d.ToString()), d);
  EXPECT_EQ(d.ToString(), "director");

  auto i = Uptane::RepositoryType::Image();
  EXPECT_EQ(Uptane::RepositoryType(i.ToString()), i);
  EXPECT_EQ(i.ToString(), "image");
}

/*
 * Hybrid root metadata: keys of several algorithms in one root, as the OTA CE server creates them with a hybrid
 * key policy (e.g. Ed25519 + ML-DSA-65, threshold 2).
 */
namespace {

using PkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

struct TestKey {
  std::string keytype;
  std::string method;
  PkeyPtr pkey{nullptr, EVP_PKEY_free};
  std::string keyid;
};

std::string PublicPem(EVP_PKEY* pkey) {
  std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
  EXPECT_EQ(PEM_write_bio_PUBKEY(bio.get(), pkey), 1);
  char* data = nullptr;
  const long len = BIO_get_mem_data(bio.get(), &data);  // NOLINT(google-runtime-int)
  return std::string(data, static_cast<size_t>(len));
}

std::string SignB64(EVP_PKEY* pkey, const std::string& message) {
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
  EXPECT_EQ(EVP_DigestSignInit_ex(ctx.get(), nullptr, nullptr, nullptr, nullptr, pkey, nullptr), 1);
  size_t len = 0;
  const auto* msg = reinterpret_cast<const unsigned char*>(message.data());
  EXPECT_EQ(EVP_DigestSign(ctx.get(), nullptr, &len, msg, message.size()), 1);
  std::string sig(len, '\0');
  EXPECT_EQ(EVP_DigestSign(ctx.get(), reinterpret_cast<unsigned char*>(&sig[0]), &len, msg, message.size()), 1);
  sig.resize(len);
  return Utils::toBase64(sig);
}

TestKey MakeKey(const std::string& algorithm, const std::string& method) {
  TestKey key;
  key.keytype = algorithm;
  key.method = method;
  key.pkey.reset(EVP_PKEY_Q_keygen(nullptr, nullptr, algorithm.c_str()));
  if (key.pkey != nullptr) {
    key.keyid = TufPublicKey::Parse(algorithm, PublicPem(key.pkey.get()))->KeyId();
  }
  return key;
}

Json::Value KeyJson(const TestKey& key) {
  Json::Value json;
  json["keytype"] = key.keytype;
  json["keyval"]["public"] = PublicPem(key.pkey.get());
  return json;
}

// A root whose root role lists the given keys with the given threshold; other roles are omitted.
Json::Value MakeRoot(const std::vector<const TestKey*>& keys, int threshold) {
  Json::Value root;
  root["signed"]["_type"] = "Root";
  root["signed"]["version"] = 1;
  root["signed"]["expires"] = "2038-01-19T03:14:06Z";
  root["signed"]["roles"]["root"]["threshold"] = threshold;
  root["signed"]["roles"]["root"]["keyids"] = Json::Value(Json::arrayValue);
  for (const TestKey* key : keys) {
    root["signed"]["keys"][key->keyid] = KeyJson(*key);
    root["signed"]["roles"]["root"]["keyids"].append(key->keyid);
  }
  root["signatures"] = Json::Value(Json::arrayValue);
  return root;
}

void AddSignature(Json::Value* root, const TestKey& key, const std::string& keyid = "",
                  const std::string& method = "") {
  Json::Value sig;
  sig["keyid"] = keyid.empty() ? key.keyid : keyid;
  sig["method"] = method.empty() ? key.method : method;
  sig["sig"] = SignB64(key.pkey.get(), Utils::jsonToCanonicalStr((*root)["signed"]));
  (*root)["signatures"].append(sig);
}

void CheckRoot(const Json::Value& json) {
  Uptane::Root accept_all(Uptane::Root::Policy::kAcceptAll);
  Uptane::Root(Uptane::RepositoryType::Director(), json, accept_all);
}

class HybridRoot : public ::testing::Test {
 protected:
  void SetUp() override {
    ed25519 = MakeKey("ED25519", "ed25519");
    mldsa = MakeKey("ML-DSA-65", "ml-dsa-65");
    if (mldsa.pkey == nullptr) {
      GTEST_SKIP() << "OpenSSL without ML-DSA (needs 3.5 or later)";
    }
  }
  TestKey ed25519;
  TestKey mldsa;
};

}  // namespace

/* Threshold 2 over Ed25519 + ML-DSA-65 is met with one signature of each. */
TEST_F(HybridRoot, BothSignaturesValid) {
  Json::Value root = MakeRoot({&ed25519, &mldsa}, 2);
  AddSignature(&root, ed25519);
  AddSignature(&root, mldsa);
  EXPECT_NO_THROW(CheckRoot(root));
}

/* With threshold 2, the Ed25519 signature alone is not enough: a client stops safely. */
TEST_F(HybridRoot, OnlyClassicSignatureFails) {
  Json::Value root = MakeRoot({&ed25519, &mldsa}, 2);
  AddSignature(&root, ed25519);
  EXPECT_THROW(CheckRoot(root), Uptane::UnmetThreshold);
}

/* A signature with a method this client doesn't support is skipped; the other one still counts. */
TEST_F(HybridRoot, UnsupportedMethodSkipped) {
  Json::Value root = MakeRoot({&ed25519, &mldsa}, 1);
  AddSignature(&root, mldsa, "", "foo-dsa-42");
  AddSignature(&root, ed25519);
  EXPECT_NO_THROW(CheckRoot(root));

  root["signed"]["roles"]["root"]["threshold"] = 2;
  root["signatures"] = Json::Value(Json::arrayValue);
  AddSignature(&root, mldsa, "", "foo-dsa-42");
  AddSignature(&root, ed25519);
  EXPECT_THROW(CheckRoot(root), Uptane::UnmetThreshold);
}

/* A key of an unknown type in root doesn't make the metadata unreadable (Uptane D3). */
TEST_F(HybridRoot, UnknownKeyTypeTolerated) {
  Json::Value root = MakeRoot({&ed25519}, 1);
  root["signed"]["keys"]["0123abcd"]["keytype"] = "FOO-DSA-42";
  root["signed"]["keys"]["0123abcd"]["keyval"]["public"] = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
  root["signed"]["roles"]["root"]["keyids"].append("0123abcd");
  AddSignature(&root, ed25519);
  EXPECT_NO_THROW(CheckRoot(root));
}

/* A signature whose method doesn't fit the key doesn't count. */
TEST_F(HybridRoot, MethodKeyMismatchDoesNotCount) {
  Json::Value root = MakeRoot({&ed25519, &mldsa}, 2);
  AddSignature(&root, ed25519);
  AddSignature(&root, mldsa, "", "ed25519");
  EXPECT_THROW(CheckRoot(root), Uptane::UnmetThreshold);
}

/* The same key listed under two key IDs counts once towards the threshold. */
TEST_F(HybridRoot, SameKeyCountsOnce) {
  Json::Value root = MakeRoot({&ed25519}, 2);
  const std::string alias = "00" + ed25519.keyid.substr(2);
  root["signed"]["keys"][alias] = KeyJson(ed25519);
  root["signed"]["roles"]["root"]["keyids"].append(alias);
  AddSignature(&root, ed25519);
  AddSignature(&root, ed25519, alias);
  EXPECT_THROW(CheckRoot(root), Uptane::UnmetThreshold);
}

#ifndef __NO_MAIN__
int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  logger_set_threshold(boost::log::trivial::trace);
  return RUN_ALL_TESTS();
}
#endif
