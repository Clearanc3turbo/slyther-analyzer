#![no_std]

pub const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
pub const MUL1: u64 = 0xBF58_476D_1CE4_E5B9;
pub const MUL2: u64 = 0x94D0_49BB_1331_11EB;

#[inline]
pub const fn mix64(x: u64) -> u64 {
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(MUL2);
    z ^ (z >> 31)
}

#[inline]
pub const fn encrypt_limbs(
    pt_limbs: &[u64; 36],
    subkeys: &[u64; 36],
    nonce_limb: u64,
) -> [u64; 36] {
    let mut ct = [0u64; 36];
    let mut chain = nonce_limb;
    let mut i = 0usize;
    while i < 36 {
        let mask = mix64(subkeys[i] ^ chain ^ ((i as u64).wrapping_mul(SPLITMIX_GAMMA)));
        let step = pt_limbs[i].wrapping_add(subkeys[i]) ^ mask;
        let c_i = step.rotate_left(((subkeys[i].wrapping_add(i as u64)) & 63) as u32);
        ct[i] = c_i;
        chain = mix64(c_i ^ chain).wrapping_add(subkeys[(i + 1) % 36]);
        i += 1;
    }
    ct
}

#[inline]
pub const fn decrypt_limbs(
    ct_limbs: &[u64; 36],
    subkeys: &[u64; 36],
    nonce_limb: u64,
) -> [u64; 36] {
    let mut pt = [0u64; 36];
    let mut chain = nonce_limb;
    let mut i = 0usize;
    while i < 36 {
        let c_i = ct_limbs[i];
        let rot = (subkeys[i].wrapping_add(i as u64)) & 63;
        let step = c_i.rotate_left(((64 - rot) & 63) as u32);
        let mask = mix64(subkeys[i] ^ chain ^ ((i as u64).wrapping_mul(SPLITMIX_GAMMA)));
        pt[i] = (step ^ mask).wrapping_sub(subkeys[i]);
        chain = mix64(c_i ^ chain).wrapping_add(subkeys[(i + 1) % 36]);
        i += 1;
    }
    pt
}
