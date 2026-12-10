/**
 * Metadata signed by the ota-tuf server, one repository per key policy, verified by aktualizr.
 *
 * The fixtures in tests/test_data/ota_tuf_signed/<policy>/ are captured from a running server with
 * scripts/capture-fixtures.sh in the uptane-pqc workspace. Each directory holds root.json, targets.json,
 * snapshot.json and timestamp.json of the image repository of one namespace created with that key policy.
 */
#include <gtest/gtest.h>

#include <iostream>
#include <memory>
#include <string>
#include <vector>

#include <boost/filesystem.hpp>

#include "crypto/tufkey.h"
#include "uptane/exceptions.h"
#include "uptane/fetcher.h"
#include "uptane/tuf.h"
#include "utilities/utils.h"

namespace {

const boost::filesystem::path kFixtures = "tests/test_data/ota_tuf_signed";

struct Repo {
  std::string policy;
  Json::Value root, targets, snapshot, timestamp;
  std::string root_text;
};

std::vector<Repo> LoadRepos() {
  std::vector<Repo> repos;
  for (const auto &entry : boost::filesystem::directory_iterator(kFixtures)) {
    if (!boost::filesystem::is_directory(entry)) {
      continue;
    }
    const auto &dir = entry.path();
    Repo repo;
    repo.policy = dir.filename().string();
    repo.root_text = Utils::readFile(dir / "root.json");
    repo.root = Utils::parseJSON(repo.root_text);
    repo.targets = Utils::parseJSONFile(dir / "targets.json");
    repo.snapshot = Utils::parseJSONFile(dir / "snapshot.json");
    repo.timestamp = Utils::parseJSONFile(dir / "timestamp.json");
    repos.push_back(repo);
  }
  std::sort(repos.begin(), repos.end(), [](const Repo &a, const Repo &b) { return a.policy < b.policy; });
  return repos;
}

// Whether this OpenSSL can verify every method used in the metadata (ML-DSA and SLH-DSA need 3.5 or later).
bool AllMethodsSupported(const Json::Value &signed_meta) {
  for (const auto &sig : signed_meta["signatures"]) {
    if (!SignatureScheme::ForMethod(sig["method"].asString())) {
      return false;
    }
  }
  return true;
}

std::shared_ptr<Uptane::Root> VerifyRoot(const Json::Value &json) {
  Uptane::Root accept_all(Uptane::Root::Policy::kAcceptAll);
  // Checks the signatures of the root against the keys and threshold it declares itself.
  return std::make_shared<Uptane::Root>(Uptane::RepositoryType::Image(), json, accept_all);
}

void VerifyAll(const Repo &repo) {
  const auto root = VerifyRoot(repo.root);
  Uptane::Targets(Uptane::RepositoryType::Image(), Uptane::Role::Targets(), repo.targets, root);
  Uptane::Snapshot(Uptane::RepositoryType::Image(), repo.snapshot, root);
  Uptane::TimestampMeta(Uptane::RepositoryType::Image(), repo.timestamp, root);
}

// Corrupts the signature with the given method, keeping it valid base64 of the same length.
Json::Value CorruptSignature(Json::Value json, const std::string &method) {
  for (auto &sig : json["signatures"]) {
    if (sig["method"].asString() == method) {
      std::string raw = Utils::fromBase64(sig["sig"].asString());
      raw[raw.size() / 2] = static_cast<char>(raw[raw.size() / 2] ^ 0x01);
      sig["sig"] = Utils::toBase64(raw);
    }
  }
  return json;
}

}  // namespace

/* Every key policy the server offers has a fixture, and every fixture verifies. */
TEST(OtaTufInterop, AllPoliciesVerify) {
  const std::vector<Repo> repos = LoadRepos();
  ASSERT_GE(repos.size(), 10U) << "fixtures missing in " << kFixtures;
  for (const Repo &repo : repos) {
    SCOPED_TRACE(repo.policy);
    if (!AllMethodsSupported(repo.root)) {
      std::cout << "Skipping " << repo.policy << ": not available in this OpenSSL\n";
      continue;
    }
    EXPECT_NO_THROW(VerifyAll(repo));
    // The client refuses root metadata above this size (see fetcher.h).
    EXPECT_LE(static_cast<int64_t>(repo.root_text.size()), Uptane::kMaxRootSize)
        << repo.policy << " root.json is " << repo.root_text.size() << " bytes";
    std::cout << repo.policy << ": root.json " << repo.root_text.size() << " bytes\n";
  }
}

/* Changing a signed field invalidates every signature. */
TEST(OtaTufInterop, TamperedRootFails) {
  for (const Repo &repo : LoadRepos()) {
    SCOPED_TRACE(repo.policy);
    if (!AllMethodsSupported(repo.root)) {
      continue;
    }
    Json::Value tampered = repo.root;
    tampered["signed"]["expires"] = "2099-01-01T00:00:00Z";
    // aktualizr reports a single invalid signature as BadKeyId, several as UnmetThreshold.
    if (repo.root["signatures"].size() == 1) {
      EXPECT_THROW(VerifyRoot(tampered), Uptane::BadKeyId);
    } else {
      EXPECT_THROW(VerifyRoot(tampered), Uptane::UnmetThreshold);
    }
  }
}

/* Hybrid policy (threshold 2 over Ed25519 + ML-DSA-65): both signatures are needed. */
TEST(OtaTufInterop, HybridNeedsBothSignatures) {
  for (const Repo &repo : LoadRepos()) {
    if (repo.policy != "hybrid-ed25519-ml-dsa-65" || !AllMethodsSupported(repo.root)) {
      continue;
    }
    EXPECT_THROW(VerifyRoot(CorruptSignature(repo.root, "ml-dsa-65")), Uptane::UnmetThreshold);
    EXPECT_THROW(VerifyRoot(CorruptSignature(repo.root, "ed25519")), Uptane::UnmetThreshold);
    return;
  }
  FAIL() << "no hybrid-ed25519-ml-dsa-65 fixture";
}

/* Either policy (threshold 1 over Ed25519 + ML-DSA-65): one valid signature is enough. */
TEST(OtaTufInterop, EitherNeedsOneSignature) {
  for (const Repo &repo : LoadRepos()) {
    if (repo.policy != "either-ed25519-ml-dsa-65" || !AllMethodsSupported(repo.root)) {
      continue;
    }
    EXPECT_NO_THROW(VerifyRoot(CorruptSignature(repo.root, "ml-dsa-65")));
    EXPECT_NO_THROW(VerifyRoot(CorruptSignature(repo.root, "ed25519")));
    EXPECT_THROW(VerifyRoot(CorruptSignature(CorruptSignature(repo.root, "ed25519"), "ml-dsa-65")),
                 Uptane::UnmetThreshold);
    return;
  }
  FAIL() << "no either-ed25519-ml-dsa-65 fixture";
}

#ifndef __NO_MAIN__
int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
#endif
