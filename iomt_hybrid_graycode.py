"""
Educational IoMT hybrid-cryptography demonstration.

Implements the paper's workflow in a SMALL TOY setting:
  1) binary message -> Gray code
  2) toy elliptic-curve ElGamal (over a small finite field)
  3) toy LWE-style additive masking of the ECC ciphertext coordinates
  4) SHA-256 hybrid-key derivation
  5) reverse operations recover the original message

IMPORTANT:
This is a teaching simulation and small research project, NOT secure or suitable 
for big data real medical/IoMT data in current time.
The elliptic curve is deliberately tiny; the LWE mask/noise are shared by both
endpoints and are not a real public-key LWE/KEM construction. Gray code is not
encryption. Use standardized, reviewed cryptographic libraries/protocols in
production (e.g. authenticated encryption plus standardized post-quantum KEM).
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Optional

# Toy curve: y^2 = x^3 + ax + b (mod p)
P_FIELD = 9739
A_CURVE = 497
B_CURVE = 1768
BASE_POINT = (1804, 5368)
IDENTITY = None  # point at infinity


def mod_inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def point_add(p1: Optional[tuple[int, int]],
              p2: Optional[tuple[int, int]]) -> Optional[tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % P_FIELD == 0:
        return IDENTITY

    if p1 == p2:
        if y1 % P_FIELD == 0:
            return IDENTITY
        slope = ((3 * x1 * x1 + A_CURVE) *
                 mod_inverse(2 * y1, P_FIELD)) % P_FIELD
    else:
        slope = ((y2 - y1) *
                 mod_inverse(x2 - x1, P_FIELD)) % P_FIELD

    x3 = (slope * slope - x1 - x2) % P_FIELD
    y3 = (slope * (x1 - x3) - y1) % P_FIELD
    return x3, y3


def scalar_multiply(scalar: int,
                    point: Optional[tuple[int, int]]) -> Optional[tuple[int, int]]:
    result = IDENTITY
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def gray_encode(bits: list[int]) -> list[int]:
    if not bits or any(bit not in (0, 1) for bit in bits):
        raise ValueError("bits must be a non-empty list containing only 0 and 1")
    gray = [bits[0]]
    gray.extend(bits[i] ^ bits[i - 1] for i in range(1, len(bits)))
    return gray


def gray_decode(gray: list[int]) -> list[int]:
    if not gray or any(bit not in (0, 1) for bit in gray):
        raise ValueError("gray must be a non-empty list containing only 0 and 1")
    bits = [gray[0]]
    for i in range(1, len(gray)):
        bits.append(gray[i] ^ bits[i - 1])
    return bits


def bits_to_int(bits: list[int]) -> int:
    return int("".join(map(str, bits)), 2)


def int_to_bits(value: int, width: int) -> list[int]:
    return [int(ch) for ch in format(value, f"0{width}b")]


def find_curve_point_for_small_value(value: int):
    """
    Deterministic toy mapping: encode value as (value+1)*G.
    Receiver uses a bounded lookup table. This is only practical for short
    demonstration messages and is NOT a general secure hash-to-curve mapping.
    """
    return scalar_multiply(value + 1, BASE_POINT)


def recover_small_value(point, max_value: int) -> int:
    current = IDENTITY
    for value in range(max_value + 1):
        current = point_add(current, BASE_POINT)
        if current == point:
            return value
    raise ValueError("Point is outside the expected message lookup range")


def lwe_mask_setup(dimension: int = 4, q: int = 12289):
    """Create toy shared LWE mask parameters A, s, e for two coordinates."""
    matrix = [[secrets.randbelow(q) for _ in range(dimension)] for _ in range(2)]
    secret = [secrets.randbelow(q) for _ in range(dimension)]
    # Small centered noise values
    noise = [secrets.randbelow(5) - 2 for _ in range(2)]
    mask = [
        (sum(matrix[row][j] * secret[j] for j in range(dimension)) + noise[row]) % q
        for row in range(2)
    ]
    return matrix, secret, noise, mask, q


def derive_hybrid_key(shared_ecc_point, lwe_mask, q: int) -> bytes:
    material = (
        f"{shared_ecc_point}|{lwe_mask[0]}|{lwe_mask[1]}|{q}"
    ).encode("utf-8")
    return hashlib.sha256(material).digest()


def encrypt_iomt_message(message: str, bit_width: int = 8) -> dict:
    raw = message.encode("utf-8")
    if len(raw) != 1:
        raise ValueError("For this small-curve demo, enter exactly ONE ASCII character.")
    value = raw[0]
    bits = int_to_bits(value, bit_width)
    gray = gray_encode(bits)
    gray_value = bits_to_int(gray)

    # ECC key generation. The toy curve base point has a small usable order.
    # Keep private scalars small and nonzero for this demonstration.
    order = 9735
    d_a = secrets.randbelow(order - 1) + 1
    d_b = secrets.randbelow(order - 1) + 1
    q_a = scalar_multiply(d_a, BASE_POINT)
    q_b = scalar_multiply(d_b, BASE_POINT)
    shared_a = scalar_multiply(d_a, q_b)
    shared_b = scalar_multiply(d_b, q_a)
    if shared_a != shared_b:
        raise RuntimeError("ECDH consistency check failed")

    # ECC ElGamal-style encryption of the mapped Gray-code value.
    pg = find_curve_point_for_small_value(gray_value)
    r = secrets.randbelow(order - 1) + 1
    c1 = scalar_multiply(r, BASE_POINT)
    c2 = point_add(pg, scalar_multiply(r, q_b))

    # LWE-style additive masking of the two ECC point coordinates.
    matrix, secret, noise, lwe_mask, q = lwe_mask_setup()
    if c1 is None or c2 is None:
        raise RuntimeError("Unexpected identity point in toy encryption")
    ecc_vector = [c2[0], c2[1]]
    cl = [(ecc_vector[i] + lwe_mask[i]) % q for i in range(2)]

    hybrid_key = derive_hybrid_key(shared_a, lwe_mask, q)

    return {
        "ciphertext": {"C1": c1, "C2": c2, "CL": cl},
        "gray_bits": gray,
        "ecc_private_receiver": d_b,
        "lwe_matrix": matrix,
        "lwe_secret": secret,
        "lwe_noise": noise,
        "lwe_mask": lwe_mask,
        "lwe_q": q,
        "hybrid_key_hex": hybrid_key.hex(),
        "original_bit_width": bit_width,
        "original_byte": value,
    }


def decrypt_iomt_message(package: dict) -> str:
    ciphertext = package["ciphertext"]
    c1 = ciphertext["C1"]
    cl = ciphertext["CL"]
    q = package["lwe_q"]

    # Step 1: LWE decapsulation/de-masking:
    # vC = CL - (A*s + e) mod q
    lwe_mask = package["lwe_mask"]
    recovered_c2_coords = [(cl[i] - lwe_mask[i]) % q for i in range(2)]
    c2 = tuple(recovered_c2_coords)

    # Step 2: ECC ElGamal decryption: PG = C2 - dB*C1
    d_b = package["ecc_private_receiver"]
    shared = scalar_multiply(d_b, c1)
    neg_shared = (shared[0], (-shared[1]) % P_FIELD)
    pg = point_add(c2, neg_shared)

    # Step 3: Recover the small Gray-code integer, then decode Gray code.
    width = package["original_bit_width"]
    gray_value = recover_small_value(pg, (1 << width) - 1)
    gray_bits = int_to_bits(gray_value, width)
    original_bits = gray_decode(gray_bits)
    byte_value = bits_to_int(original_bits)
    return bytes([byte_value]).decode("utf-8")


def main():
    print("=" * 66)
    print(" IoMT HYBRID CRYPTOGRAPHY + GENERALIZED GRAY CODE DEMO")
    print("=" * 66)
    message = input("Enter one ASCII character to encrypt (e.g. A): ")
    if len(message) != 1 or ord(message) > 127:
        print("Please enter exactly one ASCII character.")
        return

    package = encrypt_iomt_message(message)
    print("\n[1] Original message :", message)
    print("[2] Original bits    :", int_to_bits(ord(message), 8))
    print("[3] Gray code bits   :", package["gray_bits"])
    print("[4] ECC ciphertext  :")
    print("    C1 =", package["ciphertext"]["C1"])
    print("    C2 =", package["ciphertext"]["C2"])
    print("[5] Lattice layer    :")
    print("    CL =", package["ciphertext"]["CL"])
    print("[6] Hybrid key (SHA-256 digest):", package["hybrid_key_hex"])

    recovered = decrypt_iomt_message(package)
    print("\n[7] Decrypted message:", recovered)
    print("[8] Integrity check  :", "PASSED" if recovered == message else "FAILED")
    print("\nNote: this is an educational toy model, not production cryptography.")


if __name__ == "__main__":
    main()
