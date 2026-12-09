import hashlib
import hmac

U64_MASK = (1 << 64) - 1
SPLITMIX_GAMMA = 0x9E3779B97F4A7C15
MUL1 = 0xBF58476D1CE4E5B9
MUL2 = 0x94D049BB133111EB


def rotl64(x: int, r: int) -> int:
    r &= 63
    return ((x << r) | (x >> (64 - r))) & U64_MASK


def mix64(x: int) -> int:
    z = x & U64_MASK
    z = ((z ^ (z >> 30)) * MUL1) & U64_MASK
    z = ((z ^ (z >> 27)) * MUL2) & U64_MASK
    return z ^ (z >> 31)


def derive_36_limbs_from_key(key32: bytes, domain: bytes, nonce_limb: int) -> list[int]:
    out: list[int] = []
    idx = 0
    while len(out) < 36:
        msg = domain + b"|" + nonce_limb.to_bytes(8, "big") + b"|" + idx.to_bytes(4, "big")
        digest = hmac.new(key32, msg, hashlib.sha256).digest()
        for off in range(0, 32, 8):
            if len(out) < 36:
                out.append(int.from_bytes(digest[off : off + 8], "big"))
        idx += 1
    return out


def encrypt_sqbtc_36_limbs(
    plaintext: bytes, key32: bytes, nonce_limb: int, domain: bytes = b"SQBTC-36L-V1"
) -> list[int]:
    if len(plaintext) > 272:
        raise ValueError("Plaintext must be <= 272 bytes to leave 8 bytes for MAC inside 288 bytes")
    msg_frame = len(plaintext).to_bytes(8, "big") + plaintext
    pad_n = 280 - len(msg_frame)
    msg_frame += bytes([pad_n]) * pad_n

    tag8 = hmac.new(key32, domain + nonce_limb.to_bytes(8, "big") + msg_frame, hashlib.sha256).digest()[:8]
    full_288 = msg_frame + tag8

    pt_limbs = [int.from_bytes(full_288[i : i + 8], "big") for i in range(0, 288, 8)]
    subkeys = derive_36_limbs_from_key(key32, domain, nonce_limb)

    ct_limbs: list[int] = []
    chain = nonce_limb & U64_MASK
    for i in range(36):
        mask = mix64((subkeys[i] ^ chain ^ ((i * SPLITMIX_GAMMA) & U64_MASK)) & U64_MASK)
        step = ((pt_limbs[i] + subkeys[i]) & U64_MASK) ^ mask
        c_i = rotl64(step, (subkeys[i] + i) & 63)
        ct_limbs.append(c_i)
        chain = (mix64(c_i ^ chain) + subkeys[(i + 1) % 36]) & U64_MASK
    return ct_limbs


def decrypt_sqbtc_36_limbs(
    ct_limbs: list[int], key32: bytes, nonce_limb: int, domain: bytes = b"SQBTC-36L-V1"
) -> tuple[bool, bytes]:
    if len(ct_limbs) != 36:
        return False, b""
    subkeys = derive_36_limbs_from_key(key32, domain, nonce_limb)

    pt_limbs: list[int] = []
    chain = nonce_limb & U64_MASK
    for i in range(36):
        c_i = ct_limbs[i] & U64_MASK
        rot = (subkeys[i] + i) & 63
        step = rotl64(c_i, (64 - rot) & 63)
        mask = mix64((subkeys[i] ^ chain ^ ((i * SPLITMIX_GAMMA) & U64_MASK)) & U64_MASK)
        p_i = ((step ^ mask) - subkeys[i]) & U64_MASK
        pt_limbs.append(p_i)
        chain = (mix64(c_i ^ chain) + subkeys[(i + 1) % 36]) & U64_MASK

    full_288 = b"".join(x.to_bytes(8, "big") for x in pt_limbs)
    msg_frame, tag8 = full_288[:280], full_288[280:]
    expected_tag8 = hmac.new(
        key32, domain + nonce_limb.to_bytes(8, "big") + msg_frame, hashlib.sha256
    ).digest()[:8]
    if not hmac.compare_digest(tag8, expected_tag8):
        return False, b""
    msg_len = int.from_bytes(msg_frame[:8], "big")
    if msg_len > 272:
        return False, b""
    return True, msg_frame[8 : 8 + msg_len]


if __name__ == "__main__":
    key32 = bytes.fromhex("f403a50cda3e6143eb30432ac3466f0f3229b13b94dd4030682fcb64dd1196bc")
    nonce = 0x2026120800000001
    sample_ct = [
        int(v)
        for v in (
            "9675996201883554051-1765630811414995386-3987692686135358855-11686896677571587489-"
            "15381461710525039757-9257995634836515964-15472933985859731324-7443439522320969717-"
            "14798479539248649889-6951699764807929055-4538276286856356145-7558685708559262936-"
            "7071298090543270130-11138235107841175157-15958649914413578175-16234491582448591124-"
            "13501090832840690293-11871464146414741006-4025295310875293691-4538862424930510097-"
            "15142963541220884106-4318361890022441459-16381423480476505001-18411666806682702919-"
            "3142329502640608769-14659573338116585701-9870921662670100820-12035331627277017150-"
            "6992892087244088975-13350756827365557102-10726675633062843340-17283900322365555302-"
            "8011322133088956078-18021545420080690914-5272531709035796783-1358951832542092113"
        ).split("-")
    ]
    ok, msg = decrypt_sqbtc_36_limbs(sample_ct, key32, nonce)
    assert ok and msg == b"SQBTC offline 36-limb authenticated test vector"
    print("Verified:", msg.decode())
