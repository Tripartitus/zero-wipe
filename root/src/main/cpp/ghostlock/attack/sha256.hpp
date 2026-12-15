/*
 * ZeroWipe 4.4 — small SHA-256 helper for the bootloader write verifier.
 * Written in this project from the public FIPS 180-4 description. No code
 * from any third-party bootloader patching project is used.
 */

#ifndef GHOSTLOCK_ATTACK_SHA256_HPP
#define GHOSTLOCK_ATTACK_SHA256_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ghostlock::attack::sha256 {
    inline constexpr uint32_t kRound[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
            0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
            0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
            0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
            0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
            0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
            0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
            0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
            0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
    };

    inline uint32_t rotr(uint32_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (32U - n));
    }

    class Hasher final {
    public:
        Hasher() noexcept { reset(); }

        void reset() noexcept {
            state_[0] = 0x6a09e667U;
            state_[1] = 0xbb67ae85U;
            state_[2] = 0x3c6ef372U;
            state_[3] = 0xa54ff53aU;
            state_[4] = 0x510e527fU;
            state_[5] = 0x9b05688cU;
            state_[6] = 0x1f83d9abU;
            state_[7] = 0x5be0cd19U;
            bits_ = 0;
            used_ = 0;
        }

        void update(const void *data, size_t length) noexcept {
            if (length == 0 || data == nullptr) return;
            const auto *bytes = static_cast<const uint8_t *>(data);
            bits_ += static_cast<uint64_t>(length) * 8U;
            size_t offset = 0;
            if (used_ > 0) {
                const size_t take = (64U - used_) < length ? (64U - used_) : length;
                for (size_t i = 0; i < take; i++) buffer_[used_ + i] = bytes[offset + i];
                used_ += take;
                offset += take;
                if (used_ == 64U) {
                    block(buffer_);
                    used_ = 0;
                }
            }
            while (offset + 64U <= length) {
                block(bytes + offset);
                offset += 64U;
            }
            while (offset < length) {
                buffer_[used_++] = bytes[offset++];
            }
        }

        std::array<uint8_t, 32> finish() noexcept {
            const uint64_t saved_bits = bits_;
            buffer_[used_++] = 0x80U;
            if (used_ > 56U) {
                while (used_ < 64U) buffer_[used_++] = 0U;
                block(buffer_);
                used_ = 0;
            }
            while (used_ < 56U) buffer_[used_++] = 0U;
            for (int i = 0; i < 8; i++) {
                buffer_[56 + i] = static_cast<uint8_t>((saved_bits >> (56 - 8 * i)) & 0xffU);
            }
            block(buffer_);
            used_ = 0;
            std::array<uint8_t, 32> out{};
            for (size_t i = 0; i < 8; i++) {
                out[i * 4U] = static_cast<uint8_t>((state_[i] >> 24U) & 0xffU);
                out[i * 4U + 1U] = static_cast<uint8_t>((state_[i] >> 16U) & 0xffU);
                out[i * 4U + 2U] = static_cast<uint8_t>((state_[i] >> 8U) & 0xffU);
                out[i * 4U + 3U] = static_cast<uint8_t>(state_[i] & 0xffU);
            }
            return out;
        }

    private:
        void block(const uint8_t *data) noexcept {
            uint32_t w[64];
            for (size_t i = 0; i < 16; i++) {
                w[i] = (static_cast<uint32_t>(data[i * 4U]) << 24U) |
                       (static_cast<uint32_t>(data[i * 4U + 1U]) << 16U) |
                       (static_cast<uint32_t>(data[i * 4U + 2U]) << 8U) |
                       static_cast<uint32_t>(data[i * 4U + 3U]);
            }
            for (size_t i = 16; i < 64; i++) {
                const uint32_t s0 = rotr(w[i - 15], 7U) ^ rotr(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
                const uint32_t s1 = rotr(w[i - 2], 17U) ^ rotr(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }
            uint32_t a = state_[0];
            uint32_t b = state_[1];
            uint32_t c = state_[2];
            uint32_t d = state_[3];
            uint32_t e = state_[4];
            uint32_t f = state_[5];
            uint32_t g = state_[6];
            uint32_t h = state_[7];
            for (size_t i = 0; i < 64; i++) {
                const uint32_t s1 = rotr(e, 6U) ^ rotr(e, 11U) ^ rotr(e, 25U);
                const uint32_t ch = (e & f) ^ (~e & g);
                const uint32_t temp1 = h + s1 + ch + kRound[i] + w[i];
                const uint32_t s0 = rotr(a, 2U) ^ rotr(a, 13U) ^ rotr(a, 22U);
                const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                const uint32_t temp2 = s0 + maj;
                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }
            state_[0] += a;
            state_[1] += b;
            state_[2] += c;
            state_[3] += d;
            state_[4] += e;
            state_[5] += f;
            state_[6] += g;
            state_[7] += h;
        }

        uint32_t state_[8]{};
        uint64_t bits_ = 0;
        uint8_t buffer_[64]{};
        size_t used_ = 0;
    };

    inline std::array<uint8_t, 32> digest(const void *data, size_t length) noexcept {
        Hasher hasher;
        hasher.update(data, length);
        return hasher.finish();
    }

    inline std::string hex(const std::array<uint8_t, 32> &value) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.resize(64);
        for (size_t i = 0; i < value.size(); i++) {
            out[i * 2U] = kHex[(value[i] >> 4U) & 0x0fU];
            out[i * 2U + 1U] = kHex[value[i] & 0x0fU];
        }
        return out;
    }

    inline bool parse_hex(std::string_view text, std::array<uint8_t, 32> &out) noexcept {
        if (text.size() != 64) return false;
        auto nibble = [](char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < 32; i++) {
            const int hi = nibble(text[i * 2U]);
            const int lo = nibble(text[i * 2U + 1U]);
            if (hi < 0 || lo < 0) return false;
            out[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return true;
    }
} // namespace ghostlock::attack::sha256

#endif
