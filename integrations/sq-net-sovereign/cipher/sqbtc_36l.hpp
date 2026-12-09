#pragma once

#include <array>
#include <bit>
#include <cstdint>

namespace sqbtc36l {

inline constexpr uint64_t kSplitMixGamma = 0x9E3779B97F4A7C15ULL;
inline constexpr uint64_t kMul1          = 0xBF58476D1CE4E5B9ULL;
inline constexpr uint64_t kMul2          = 0x94D049BB133111EBULL;

[[nodiscard]] constexpr uint64_t rotl64(uint64_t x, uint64_t r) noexcept {
    return std::rotl(x, static_cast<int>(r & 63ULL));
}

[[nodiscard]] constexpr uint64_t mix64(uint64_t x) noexcept {
    uint64_t z = x;
    z = (z ^ (z >> 30)) * kMul1;
    z = (z ^ (z >> 27)) * kMul2;
    return z ^ (z >> 31);
}

[[nodiscard]] constexpr std::array<uint64_t, 36> encrypt_limbs(
    const std::array<uint64_t, 36>& pt_limbs,
    const std::array<uint64_t, 36>& subkeys,
    uint64_t nonce_limb
) noexcept {
    std::array<uint64_t, 36> ct{};
    uint64_t chain = nonce_limb;
    for (size_t i = 0; i < 36; ++i) {
        const uint64_t mask = mix64(subkeys[i] ^ chain ^ (static_cast<uint64_t>(i) * kSplitMixGamma));
        const uint64_t step = (pt_limbs[i] + subkeys[i]) ^ mask;
        const uint64_t c_i  = rotl64(step, subkeys[i] + i);
        ct[i] = c_i;
        chain = mix64(c_i ^ chain) + subkeys[(i + 1) % 36];
    }
    return ct;
}

[[nodiscard]] constexpr std::array<uint64_t, 36> decrypt_limbs(
    const std::array<uint64_t, 36>& ct_limbs,
    const std::array<uint64_t, 36>& subkeys,
    uint64_t nonce_limb
) noexcept {
    std::array<uint64_t, 36> pt{};
    uint64_t chain = nonce_limb;
    for (size_t i = 0; i < 36; ++i) {
        const uint64_t c_i   = ct_limbs[i];
        const uint64_t rot   = (subkeys[i] + i) & 63ULL;
        const uint64_t step  = rotl64(c_i, (64ULL - rot) & 63ULL);
        const uint64_t mask  = mix64(subkeys[i] ^ chain ^ (static_cast<uint64_t>(i) * kSplitMixGamma));
        pt[i] = (step ^ mask) - subkeys[i];
        chain = mix64(c_i ^ chain) + subkeys[(i + 1) % 36];
    }
    return pt;
}

} // namespace sqbtc36l
