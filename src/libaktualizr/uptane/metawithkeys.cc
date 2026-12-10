#include "uptane/tuf.h"

#include <optional>

#include "logging/logging.h"
#include "uptane/exceptions.h"
#include "utilities/utils.h"

using Uptane::MetaWithKeys;

MetaWithKeys::MetaWithKeys(const Json::Value &json) : BaseMeta(json) {}
MetaWithKeys::MetaWithKeys(RepositoryType repo, const Role &role, const Json::Value &json,
                           const std::shared_ptr<MetaWithKeys> &signer)
    : BaseMeta(repo, role, json, signer) {}

void Uptane::MetaWithKeys::ParseKeys(const RepositoryType repo, const Json::Value &keys) {
  // Keys that can't be used (unknown algorithm, malformed, keytype contradicting the key) are skipped rather than
  // rejecting the whole metadata: signatures from them don't count, and the role thresholds decide. This lets
  // metadata introduce new algorithms before every client supports them.
  for (auto it = keys.begin(); it != keys.end(); ++it) {
    const KeyId keyid = it.key().asString();
    const Json::Value &key_json = *it;
    if (!key_json["keytype"].isString() || !key_json["keyval"].isObject() ||
        !key_json["keyval"]["public"].isString()) {
      LOG_WARNING << "Ignoring malformed key " << keyid << " in " << repo.ToString() << " metadata";
      continue;
    }
    std::optional<TufPublicKey> key =
        TufPublicKey::Parse(key_json["keytype"].asString(), key_json["keyval"]["public"].asString());
    if (!key) {
      LOG_WARNING << "Ignoring unusable key " << keyid << " in " << repo.ToString() << " metadata";
      continue;
    }
    keys_.insert_or_assign(keyid, std::move(*key));
  }
}

void Uptane::MetaWithKeys::ParseRole(const RepositoryType repo, const Json::ValueConstIterator &it, const Role &role,
                                     const std::string &meta_role) {
  if (role == Role::InvalidRole()) {
    LOG_WARNING << "Invalid role in " << meta_role << ".json";
    LOG_TRACE << "Role name:" << role;
    return;
  }
  // Threshold
  const int64_t requiredThreshold = (*it)["threshold"].asInt64();
  if (requiredThreshold < kMinSignatures) {
    // static_cast<int64_t> is to stop << taking a reference to kMinSignatures
    // http://www.stroustrup.com/bs_faq2.html#in-class
    // this occurs in Boost 1.62 (and possibly other versions)
    LOG_DEBUG << "Failing with threshold for role " << role << " too small: " << requiredThreshold << " < "
              << static_cast<int64_t>(kMinSignatures);
    throw IllegalThreshold(repo, "The role " + role.ToString() + " had an illegal signature threshold.");
  }
  if (kMaxSignatures < requiredThreshold) {
    // static_cast<int> is to stop << taking a reference to kMaxSignatures
    // http://www.stroustrup.com/bs_faq2.html#in-class
    // this occurs in Boost 1.62  (and possibly other versions)
    LOG_DEBUG << "Failing with threshold for role " << role << " too large: " << static_cast<int>(kMaxSignatures)
              << " < " << requiredThreshold;
    throw IllegalThreshold(repo, meta_role + ".json contains a role that requires too many signatures");
  }
  thresholds_for_role_[role] = requiredThreshold;

  // KeyIds
  const Json::Value keyids = (*it)["keyids"];
  for (auto itk = keyids.begin(); itk != keyids.end(); ++itk) {
    keys_for_role_.insert(std::make_pair(role, (*itk).asString()));
  }
}

void Uptane::MetaWithKeys::UnpackSignedObject(const RepositoryType repo, const Role &role,
                                              const Json::Value &signed_object) {
  const Uptane::Role type(signed_object["signed"]["_type"].asString());
  if (role.IsDelegation()) {
    if (type != Uptane::Role::Targets()) {
      LOG_ERROR << "Delegated role " << role << " has an invalid type: " << type;
      throw SecurityException(repo, "Delegated role " + role.ToString() + " has invalid type " + type.ToString());
    }
  } else if (role != type) {
    LOG_ERROR << "Metadata type " << type << " does not match expected role: " << role;
    throw SecurityException(repo,
                            "Metadata type " + type.ToString() + " does not match expected role " + role.ToString());
  }

  const std::string canonical = Utils::jsonToCanonicalStr(signed_object["signed"]);
  // NOLINTNEXTLINE(performance-unnecessary-copy-initialization)
  const Json::Value signatures = signed_object["signatures"];
  int valid_signatures = 0;

  std::set<std::string> used_keyids;
  // Each key counts at most once towards the threshold, even if it is listed under several key IDs.
  std::set<std::string> counted_keys;
  for (auto sig = signatures.begin(); sig != signatures.end(); ++sig) {
    const std::string keyid = (*sig)["keyid"].asString();
    if (used_keyids.count(keyid) != 0) {
      throw NonUniqueSignatures(repo, role.ToString());
    }
    used_keyids.insert(keyid);

    const auto key = keys_.find(keyid);
    if (key == keys_.end()) {
      LOG_DEBUG << "Signed by unknown KeyId: " << keyid << ". Skipping.";
      continue;
    }

    if (keys_for_role_.count(std::make_pair(role, keyid)) == 0U) {
      LOG_WARNING << "KeyId " << keyid << " is not valid to sign for this role (" << role << ").";
      continue;
    }

    const std::string method = (*sig)["method"].asString();
    const std::string signature = (*sig)["sig"].asString();
    switch (key->second.Verify(method, signature, canonical)) {
      case TufPublicKey::VerifyResult::kValid:
        if (counted_keys.insert(key->second.Der()).second) {
          valid_signatures++;
        } else {
          LOG_WARNING << "KeyId " << keyid << " is a key that already signed " << role << "; counting it once.";
        }
        break;
      case TufPublicKey::VerifyResult::kInvalid:
      default:
        LOG_WARNING << "Signature was present but invalid: " << signature << " with KeyId: " << keyid;
        break;
      case TufPublicKey::VerifyResult::kUnsupportedMethod:
        LOG_INFO << "Skipping signature with unsupported method " << method << " from KeyId " << keyid;
        break;
      case TufPublicKey::VerifyResult::kMethodKeyMismatch:
        LOG_WARNING << "Signature method " << method << " does not fit KeyId " << keyid << ". Skipping.";
        break;
    }
  }
  const int64_t threshold = thresholds_for_role_[role];
  if (threshold < kMinSignatures || kMaxSignatures < threshold) {
    throw IllegalThreshold(repo, "Invalid signature threshold");
  }
  // One signature and it is bad: throw bad key ID.
  // Multiple signatures but not enough good ones to pass threshold: throw unmet threshold.
  if (signatures.size() == 1 && valid_signatures == 0) {
    throw BadKeyId(repo);
  }
  if (valid_signatures < threshold) {
    throw UnmetThreshold(repo, role.ToString());
  }
}
