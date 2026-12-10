#include <gtest/gtest.h>

#include "libaktualizr/types.h"

TimeStamp now("2017-01-01T01:00:00Z");

/* Parse Uptane timestamps. */
TEST(Types, TimeStampParsing) {
  TimeStamp t_old("2038-01-19T02:00:00Z");
  TimeStamp t_new("2038-01-19T03:14:06Z");

  TimeStamp t_invalid;

  EXPECT_LT(t_old, t_new);
  EXPECT_GT(t_new, t_old);
  EXPECT_FALSE(t_invalid < t_old);
  EXPECT_FALSE(t_old < t_invalid);
  EXPECT_FALSE(t_invalid < t_invalid);
}

/* Throw an exception if an Uptane timestamp is invalid. */
TEST(Types, TimeStampParsingInvalid) { EXPECT_THROW(TimeStamp("2038-01-19T0"), TimeStamp::InvalidTimeStamp); }

/* Get current time. */
TEST(Types, TimeStampNow) {
  TimeStamp t_past("1982-12-13T02:00:00Z");
  TimeStamp t_future("2038-01-19T03:14:06Z");
  TimeStamp t_now(TimeStamp::Now());

  EXPECT_LT(t_past, t_now);
  EXPECT_LT(t_now, t_future);
}

TEST(Types, ResultCode) {
  data::ResultCode ok_res{data::ResultCode::Numeric::kOk};
  EXPECT_EQ(ok_res.num_code, data::ResultCode::Numeric::kOk);
  EXPECT_EQ(ok_res.ToString(), "OK");
  std::string repr = ok_res.toRepr();
  EXPECT_EQ(repr, "\"OK\":0");
  EXPECT_EQ(data::ResultCode::fromRepr(repr), ok_res);

  // legacy format
  EXPECT_EQ(data::ResultCode::fromRepr("OK:0"), ok_res);

  // !
  EXPECT_NE(ok_res, data::ResultCode(data::ResultCode::Numeric::kOk, "OK2"));
  EXPECT_NE(ok_res, data::ResultCode(data::ResultCode::Numeric::kGeneralError, "OK"));
  EXPECT_EQ(data::ResultCode::fromRepr("OK"), data::ResultCode(data::ResultCode::Numeric::kUnknown, "OK"));
}

/* Key types are open: any name is accepted, and the built-in ones keep their names. */
TEST(KeyType, Names) {
  EXPECT_EQ(KeyType::FromName("ed25519"), KeyType::kED25519);
  EXPECT_EQ(KeyType::FromName("\"RSA3072\""), KeyType::kRSA3072);
  EXPECT_EQ(KeyType::FromName("ml-dsa-65").Name(), "ML-DSA-65");
  EXPECT_EQ(KeyType::FromName(""), KeyType::kUnknown);
  EXPECT_EQ(KeyType::FromName("unknown"), KeyType::kUnknown);
  EXPECT_FALSE(KeyType::kUnknown.IsKnown());
  EXPECT_EQ(KeyType(), KeyType::kUnknown);
}

/* keytype and method strings must match what the server (ota-tuf) uses. */
TEST(KeyType, TufKeytypeAndMethod) {
  EXPECT_EQ(KeyType::kRSA2048.TufKeytype(), "RSA");
  EXPECT_EQ(KeyType::kRSA4096.RsaBits(), 4096);
  EXPECT_EQ(KeyType::kRSA2048.Method(), "rsassa-pss-sha256");
  EXPECT_EQ(KeyType::kED25519.TufKeytype(), "ED25519");
  EXPECT_EQ(KeyType::kED25519.Method(), "ed25519");
  EXPECT_EQ(KeyType::FromName("ECPRIME256V1").Method(), "ecPrime256v1");
  EXPECT_EQ(KeyType::FromName("ML-DSA-65").TufKeytype(), "ML-DSA-65");
  EXPECT_EQ(KeyType::FromName("ML-DSA-65").Method(), "ml-dsa-65");
  EXPECT_EQ(KeyType::FromName("SLH-DSA-SHA2-128S").Method(), "slh-dsa-sha2-128s");
  EXPECT_FALSE(KeyType::FromName("RSA").IsRsa());
  EXPECT_FALSE(KeyType::FromName("RSAX").IsRsa());
}

TEST(KeyType, StreamRoundTrip) {
  for (const KeyType &kt : {KeyType::kED25519, KeyType::kRSA2048, KeyType::FromName("ML-DSA-65"), KeyType::kUnknown}) {
    std::stringstream ss;
    ss << kt;
    KeyType parsed = KeyType::kRSA4096;
    ss >> parsed;
    EXPECT_EQ(parsed, kt) << ss.str();
  }
}

#ifndef __NO_MAIN__
int main(int argc, char **argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
#endif
