// Golden frames from vynkor-wire (testdata/golden_frames.json, vendored
// byte-identical as tests/golden/golden_frames.json). The Rust crate generates
// the file; these tests check the C++ codec decodes every vector the same way
// and that protobuf bytes and canonical JSON round-trip.
#include <gtest/gtest.h>

#include "vynkor/error.hpp"
#include "vynkor/framing.hpp"
#include "vynkor/mac.hpp"
#include "vynkor_protocol.pb.h"

#include <google/protobuf/struct.pb.h>
#include <google/protobuf/util/json_util.h>
#include <google/protobuf/util/message_differencer.h>
#include <openssl/sha.h>

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace vynkor;
using google::protobuf::ListValue;
using google::protobuf::Struct;
using google::protobuf::Value;

namespace {

const Struct& golden() {
    static const Struct root = [] {
        std::ifstream in(VYNKOR_GOLDEN_PATH);
        if (!in) throw std::runtime_error("cannot open " VYNKOR_GOLDEN_PATH);
        std::stringstream ss;
        ss << in.rdbuf();
        Struct s;
        auto st = google::protobuf::util::JsonStringToMessage(ss.str(), &s);
        if (!st.ok()) throw std::runtime_error("golden JSON: " + st.ToString());
        return s;
    }();
    return root;
}

const Value& field(const Struct& s, const std::string& key) {
    auto it = s.fields().find(key);
    if (it == s.fields().end()) throw std::runtime_error("missing key: " + key);
    return it->second;
}

bool has(const Struct& s, const std::string& key) { return s.fields().count(key) != 0; }

std::string str(const Struct& s, const std::string& key) { return field(s, key).string_value(); }

uint64_t num(const Struct& s, const std::string& key) {
    return static_cast<uint64_t>(field(s, key).number_value());
}

std::vector<uint8_t> unhex(const std::string& h) {
    std::vector<uint8_t> out;
    out.reserve(h.size() / 2);
    for (size_t i = 0; i + 1 < h.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(h.substr(i, 2), nullptr, 16)));
    return out;
}

std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 0xf]);
    }
    return s;
}

std::string hex(const std::vector<uint8_t>& v) { return hex(v.data(), v.size()); }

std::string sha256_hex(const std::vector<uint8_t>& v) {
    uint8_t md[SHA256_DIGEST_LENGTH];
    SHA256(v.data(), v.size(), md);
    return hex(md, sizeof md);
}

std::array<uint8_t, 32> key_of(const std::string& h) {
    auto v = unhex(h);
    std::array<uint8_t, 32> k{};
    std::copy(v.begin(), v.end(), k.begin());
    return k;
}

const Struct& mac_vector() { return field(golden(), "mac_vectors").list_value().values(0).struct_value(); }

FrameResult parse(const std::vector<uint8_t>& wire, const std::array<uint8_t, 32>* key = nullptr) {
    size_t consumed = 0;
    auto r = parse_frame_from_buffer(wire.data(), wire.size(), key, &consumed);
    EXPECT_EQ(consumed, wire.size());
    return r;
}

std::string target_of(const std::vector<uint8_t>& wire) {
    std::string t(reinterpret_cast<const char*>(wire.data() + 8), 32);
    return t.substr(0, t.find('\0'));
}

} // namespace

TEST(GoldenFrames, FormatVersion) { EXPECT_EQ(num(golden(), "format_version"), 1u); }

TEST(GoldenFrames, MacVector) {
    const Struct& mv = mac_vector();
    auto key = derive_session_key(unhex(str(mv, "jwt_secret_hex")),
                                  unhex(str(mv, "session_nonce_hex")), str(mv, "plugin_id"));
    EXPECT_EQ(hex(key.data(), key.size()), str(mv, "session_key_hex"));
    auto h = unhex(str(mv, "header_hex"));
    auto p = unhex(str(mv, "payload_hex"));
    auto tag = compute_tag(key, h.data(), h.size(), p.data(), p.size());
    EXPECT_EQ(hex(tag.data(), tag.size()), str(mv, "tag_hex"));
}

TEST(GoldenFrames, FramesDecode) {
    const auto key = key_of(str(mac_vector(), "session_key_hex"));
    const ListValue& frames = field(golden(), "frames").list_value();
    ASSERT_GT(frames.values_size(), 0);

    for (const Value& fv : frames.values()) {
        const Struct& f = fv.struct_value();
        const std::string name = str(f, "name");
        SCOPED_TRACE(name);
        const Struct& e = field(f, "expect").struct_value();
        const auto wire = unhex(str(f, "wire_hex"));

        if (!field(e, "ok").bool_value()) {
            const std::string err = str(e, "error");
            if (err == "magic_mismatch")
                EXPECT_THROW(parse(wire), VynkorFrameMagicMismatch);
            else if (err == "crc_mismatch")
                EXPECT_THROW(parse(wire), VynkorFrameCrcMismatch);
            else if (err == "payload_too_large")
                EXPECT_THROW(parse(wire), VynkorPayloadTooLarge);
            else
                ADD_FAILURE() << "unknown error kind " << err;
            continue;
        }

        FrameResult r = parse(wire);
        EXPECT_EQ(r.flags, num(e, "flags"));
        EXPECT_EQ(r.flags & FLAG_COMPRESSED, 0);
        EXPECT_EQ(target_of(wire), str(e, "target"));
        if (has(e, "payload_hex")) {
            EXPECT_EQ(hex(r.payload), str(e, "payload_hex"));
        } else {
            EXPECT_EQ(r.payload.size(), num(e, "payload_len"));
            EXPECT_EQ(sha256_hex(r.payload), str(e, "payload_sha256"));
        }

        if (has(e, "mac_valid")) {
            ASSERT_TRUE(r.has_mac);
            const bool valid = field(e, "mac_valid").bool_value();
            EXPECT_EQ(verify_tag(key, r.raw_header.data(), r.raw_header.size(),
                                 r.payload.data(), r.payload.size(), r.mac.data(), r.mac.size()),
                      valid);
            if (valid)
                EXPECT_EQ(parse(wire, &key).payload, r.payload);
            else
                EXPECT_THROW(parse(wire, &key), VynkorInternal);
        } else {
            EXPECT_FALSE(r.has_mac);
        }

        if (has(e, "fragment")) {
            const Struct& fe = field(e, "fragment").struct_value();
            auto fh = parse_frag_header(r.payload.data(), r.payload.size());
            ASSERT_TRUE(fh.has_value());
            EXPECT_EQ(fh->fragment_id, num(fe, "fragment_id"));
            EXPECT_EQ(fh->sequence, num(fe, "sequence"));
            EXPECT_EQ(fh->total, num(fe, "total"));
            EXPECT_EQ(fh->stream_id, num(fe, "stream_id"));
            EXPECT_EQ(hex(r.payload.data() + FRAG_HEADER_SIZE, r.payload.size() - FRAG_HEADER_SIZE),
                      str(fe, "chunk_hex"));
        }
    }
}

TEST(GoldenFrames, ProtobufVectors) {
    const ListValue& protos = field(golden(), "protobuf").list_value();
    ASSERT_GT(protos.values_size(), 0);

    for (const Value& pv : protos.values()) {
        const Struct& p = pv.struct_value();
        SCOPED_TRACE(str(p, "name"));
        ASSERT_EQ(str(p, "message"), "vynkor.Envelope");
        const auto raw = unhex(str(p, "bytes_hex"));
        const std::string raw_s(raw.begin(), raw.end());

        vynkor::Envelope decoded;
        ASSERT_TRUE(decoded.ParseFromString(raw_s));

        std::string json;
        ASSERT_TRUE(google::protobuf::util::MessageToJsonString(field(p, "json").struct_value(), &json).ok());
        vynkor::Envelope from_json;
        auto st = google::protobuf::util::JsonStringToMessage(json, &from_json);
        ASSERT_TRUE(st.ok()) << st.ToString();

        EXPECT_TRUE(google::protobuf::util::MessageDifferencer::Equals(decoded, from_json));
        EXPECT_EQ(from_json.SerializeAsString(), raw_s);
    }
}
