#include "protocolo_avss/auxiliares/transcript.hpp"

#include <stdexcept>
#include <NTL/ZZ_p.h>

namespace {

constexpr uint8_t TRANSCRIPT_STATE_PREFIX = 0x02;
constexpr uint8_t TRANSCRIPT_OUTPUT_PREFIX = 0x03;
constexpr uint8_t OP_INIT = 'I';
constexpr uint8_t OP_ABSORB = 'A';
constexpr uint8_t OP_CHALLENGE = 'C';

void put_u64(std::vector<uint8_t>& buf, uint64_t v) {
    for (int k = 7; k >= 0; --k)
        buf.push_back(static_cast<uint8_t>(v >> (8 * k)));
}

void put_labeled(std::vector<uint8_t>& buf, const std::string& label) {
    put_u64(buf, label.size());
    buf.insert(buf.end(), label.begin(), label.end());
}

uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int k = 0; k < 8; ++k) v = (v << 8) | p[k];
    return v;
}

} // namespace

Transcript::Transcript(const std::string& protocol_label) {
    state_.fill(0);
    update(OP_INIT, protocol_label, nullptr, 0);
}

void Transcript::update(uint8_t op, const std::string& label,
                        const uint8_t* data, std::size_t len) {
    std::vector<uint8_t> buf;
    buf.reserve(1 + HASH_SIZE + 1 + 8 + label.size() + 8 + len);
    buf.push_back(TRANSCRIPT_STATE_PREFIX);
    buf.insert(buf.end(), state_.begin(), state_.end());
    buf.push_back(op);
    put_labeled(buf, label);
    put_u64(buf, len);
    if (len > 0) buf.insert(buf.end(), data, data + len);
    state_ = hash_bytes(buf.data(), buf.size());
}

void Transcript::absorb_bytes(const std::string& label, const uint8_t* data, std::size_t len) {
    update(OP_ABSORB, label, data, len);
}

void Transcript::absorb_u64(const std::string& label, uint64_t value) {
    std::vector<uint8_t> buf;
    put_u64(buf, value);
    absorb_bytes(label, buf.data(), buf.size());
}

void Transcript::absorb_zz(const std::string& label, const NTL::ZZ& value) {
    if (NTL::sign(value) < 0)
        throw std::invalid_argument("Transcript: negative integers are not encoded.");
    std::vector<uint8_t> buf(static_cast<std::size_t>(NTL::NumBytes(value)));
    if (!buf.empty())
        NTL::BytesFromZZ(buf.data(), value, static_cast<long>(buf.size()));
    absorb_bytes(label, buf.data(), buf.size());
}

void Transcript::absorb_field(const std::string& label, const FieldElement& value) {
    const long width = NTL::NumBytes(NTL::ZZ_p::modulus());
    std::vector<uint8_t> buf(static_cast<std::size_t>(width));
    NTL::BytesFromZZ(buf.data(), NTL::rep(value), width);
    absorb_bytes(label, buf.data(), buf.size());
}

void Transcript::absorb_fields(const std::string& label, const std::vector<FieldElement>& values) {
    absorb_u64(label + ".len", values.size());
    for (const auto& v : values) absorb_field(label, v);
}

void Transcript::absorb_commitment(const std::string& label, const Commitment& c) {
    absorb_bytes(label, c.data(), c.size());
}

void Transcript::absorb_commitments(const std::string& label, const std::vector<Commitment>& cs) {
    absorb_u64(label + ".len", cs.size());
    for (const auto& c : cs) absorb_commitment(label, c);
}

Hash_type Transcript::challenge_bytes(const std::string& label) {
    std::vector<uint8_t> buf;
    buf.push_back(TRANSCRIPT_OUTPUT_PREFIX);
    buf.insert(buf.end(), state_.begin(), state_.end());
    put_labeled(buf, label);
    const Hash_type out = hash_bytes(buf.data(), buf.size());
    // El reto se absorbe: los siguientes retos dependen de él.
    update(OP_CHALLENGE, label, out.data(), out.size());
    return out;
}

FieldElement Transcript::challenge_field(const std::string& label) {
    const Hash_type h = challenge_bytes(label);
    NTL::ZZ z;
    NTL::ZZFromBytes(z, h.data(), static_cast<long>(h.size()));
    FieldElement x;
    NTL::conv(x, z % NTL::ZZ_p::modulus());
    return x;
}

std::size_t Transcript::challenge_index(const std::string& label, std::size_t bound) {
    if (bound == 0)
        throw std::invalid_argument("Transcript: challenge_index needs bound > 0.");
    const uint64_t b = static_cast<uint64_t>(bound);
    // rem = 2^64 mod b. Se aceptan v < 2^64 - rem (un múltiplo exacto de b),
    // de modo que cada resto v % b tiene la misma probabilidad.
    const uint64_t rem = (UINT64_MAX % b + 1) % b;
    const uint64_t accept_below = 0 - rem;  // 2^64 - rem (mod 2^64)
    for (;;) {
        const Hash_type h = challenge_bytes(label);
        for (std::size_t off = 0; off + 8 <= h.size(); off += 8) {
            const uint64_t v = read_u64(h.data() + off);
            if (rem == 0 || v < accept_below)
                return static_cast<std::size_t>(v % b);
        }
    }
}

std::vector<std::size_t> Transcript::challenge_indices(
    const std::string& label, std::size_t count, std::size_t bound) {
    std::vector<std::size_t> out;
    out.reserve(count);
    for (std::size_t k = 0; k < count; ++k)
        out.push_back(challenge_index(label, bound));
    return out;
}
