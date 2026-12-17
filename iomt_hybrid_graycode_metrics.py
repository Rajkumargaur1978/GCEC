"""
IoMT GGC + ECC + LWE performance evaluation (educational simulation).

Implements and compares:
  1) ECC-only: GGC -> toy ECC ElGamal -> decrypt -> inverse GGC
  2) LWE-only: GGC -> toy shared-mask LWE-style layer -> unmask -> inverse GGC
  3) Hybrid:   GGC -> ECC ElGamal -> LWE-style masking of ECC coordinates

Metrics:
  - encryption/decryption CPU time (measured with perf_counter)
  - network transmission delay (modeled from packet size, bandwidth,
    propagation delay, and queueing delay)
  - computational overhead (estimated primitive-operation count)
  - energy consumption (model: compute power + transmit energy/bit)
  - throughput (payload bits / end-to-end modeled time)
  - communication overhead (ciphertext bytes - plaintext bytes)

SECURITY WARNING:
This is a reproducible research prototype for evaluating the equations and
performance-metric plumbing. 
  * The ECC curve is deliberately tiny and must never protect real data.
  * The LWE layer below is an additive shared-mask demonstration, not a
    standardized LWE encryption/KEM. The receiver is given the same mask.
  * Gray code is an encoding, not encryption.
For real systems use reviewed libraries and standardized constructions
(e.g. a standardized ECC scheme / ML-KEM and AEAD such as AES-GCM or
ChaCha20-Poly1305). 

Run in VS Code:
    python iomt_hybrid_graycode_demo.py
Optional:
    python iomt_hybrid_graycode_demo.py --message "IoMT test" --repeats 30
    python iomt_hybrid_graycode_demo.py --bandwidth-mbps 5 --propagation-ms 20
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import math
import secrets
import statistics
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# --------------------------- Toy ECC parameters ---------------------------

P_FIELD = 9739
A_CURVE = 497
B_CURVE = 1768
BASE_POINT = (1804, 5368)
IDENTITY = None
TOY_ORDER = 9735
LWE_Q = 12289
LWE_DIMENSION = 4


def mod_inverse(value: int, modulus: int) -> int:
    return pow(value % modulus, -1, modulus)


def point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1

    x1, y1 = p1
    x2, y2 = p2

    if x1 == x2 and (y1 + y2) % P_FIELD == 0:
        return None

    if p1 == p2:
        if y1 % P_FIELD == 0:
            return None
        slope = ((3 * x1 * x1 + A_CURVE) *
                 mod_inverse(2 * y1, P_FIELD)) % P_FIELD
    else:
        slope = ((y2 - y1) *
                 mod_inverse(x2 - x1, P_FIELD)) % P_FIELD

    x3 = (slope * slope - x1 - x2) % P_FIELD
    y3 = (slope * (x1 - x3) - y1) % P_FIELD
    return x3, y3


def scalar_multiply(scalar: int, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        scalar >>= 1
    return result


def gray_encode_bytes(data: bytes) -> list[int]:
    """Apply the paper's GGC recurrence independently to each 8-bit byte."""
    encoded = []
    for value in data:
        bits = [(value >> shift) & 1 for shift in range(7, -1, -1)]
        gray = [bits[0]]
        gray.extend(bits[i] ^ bits[i - 1] for i in range(1, 8))
        encoded.append(int("".join(map(str, gray)), 2))
    return encoded


def gray_decode_bytes(gray_values: list[int]) -> bytes:
    decoded = bytearray()
    for gray_value in gray_values:
        gray = [(gray_value >> shift) & 1 for shift in range(7, -1, -1)]
        bits = [gray[0]]
        for i in range(1, 8):
            bits.append(gray[i] ^ bits[i - 1])
        decoded.append(int("".join(map(str, bits)), 2))
    return bytes(decoded)


def ecc_map_byte(value: int):
    # Toy injective mapping for values 0..255: (value + 1) * G.
    return scalar_multiply(value + 1, BASE_POINT)


def ecc_unmap_byte(point) -> int:
    current = None
    for value in range(256):
        current = point_add(current, BASE_POINT)
        if current == point:
            return value
    raise ValueError("ECC point did not map to an 8-bit Gray-code value")


@dataclass
class ECCKeys:
    sender_private: int
    receiver_private: int
    sender_public: tuple
    receiver_public: tuple
    shared: tuple


def make_ecc_keys() -> ECCKeys:
    da = secrets.randbelow(TOY_ORDER - 1) + 1
    db = secrets.randbelow(TOY_ORDER - 1) + 1
    qa = scalar_multiply(da, BASE_POINT)
    qb = scalar_multiply(db, BASE_POINT)
    shared_a = scalar_multiply(da, qb)
    shared_b = scalar_multiply(db, qa)
    if shared_a != shared_b or shared_a is None:
        raise RuntimeError("Toy ECDH key agreement failed")
    return ECCKeys(da, db, qa, qb, shared_a)


def ecc_encrypt(gray_values: list[int], keys: ECCKeys):
    ciphertext = []
    scalar_mult_count = 0
    for value in gray_values:
        message_point = ecc_map_byte(value)
        r = secrets.randbelow(TOY_ORDER - 1) + 1
        c1 = scalar_multiply(r, BASE_POINT)
        shared_r = scalar_multiply(r, keys.receiver_public)
        c2 = point_add(message_point, shared_r)
        if c1 is None or c2 is None:
            raise RuntimeError("Unexpected point at infinity")
        ciphertext.append((c1[0], c1[1], c2[0], c2[1]))
        scalar_mult_count += 3  # map, rG, rQ
    return ciphertext, scalar_mult_count


def ecc_decrypt(ciphertext, keys: ECCKeys):
    gray_values = []
    scalar_mult_count = 0
    for x1, y1, x2, y2 in ciphertext:
        c1 = (x1, y1)
        c2 = (x2, y2)
        shared = scalar_multiply(keys.receiver_private, c1)
        negative_shared = (shared[0], (-shared[1]) % P_FIELD)
        message_point = point_add(c2, negative_shared)
        gray_values.append(ecc_unmap_byte(message_point))
        scalar_mult_count += 1
    return gray_values, scalar_mult_count


# ---------------------------- Toy LWE layer -------------------------------

@dataclass
class LWEContext:
    matrix: list[list[int]]
    secret: list[int]
    noise: list[int]
    modulus: int
    dimension: int


def make_lwe_context(row_count: int) -> LWEContext:
    matrix = [
        [secrets.randbelow(LWE_Q) for _ in range(LWE_DIMENSION)]
        for _ in range(row_count)
    ]
    secret = [secrets.randbelow(LWE_Q) for _ in range(LWE_DIMENSION)]
    noise = [secrets.randbelow(5) - 2 for _ in range(row_count)]
    return LWEContext(matrix, secret, noise, LWE_Q, LWE_DIMENSION)


def lwe_masks(context: LWEContext) -> list[int]:
    return [
        (sum(context.matrix[i][j] * context.secret[j]
             for j in range(context.dimension)) + context.noise[i])
        % context.modulus
        for i in range(len(context.matrix))
    ]


def lwe_encrypt(values: list[int], context: LWEContext):
    masks = lwe_masks(context)
    encrypted = [(v + masks[i]) % context.modulus
                 for i, v in enumerate(values)]
    # Per row: dimension multiply-accumulates + one modular addition.
    ops = len(values) * (context.dimension + 1)
    return encrypted, masks, ops


def lwe_decrypt(encrypted: list[int], masks: list[int], modulus: int):
    recovered = [(encrypted[i] - masks[i]) % modulus
                 for i in range(len(encrypted))]
    return recovered, len(encrypted)


# ------------------------- Experiment / metrics ---------------------------

@dataclass
class NetworkConfig:
    bandwidth_mbps: float = 1.0
    propagation_ms: float = 10.0
    queue_ms: float = 1.0
    compute_power_mw: float = 250.0
    tx_energy_nj_per_bit: float = 50.0
    integer_bytes: int = 4
    packet_header_bytes: int = 32


def serialize_integer_vector_count(integer_count: int, cfg: NetworkConfig) -> int:
    return cfg.packet_header_bytes + integer_count * cfg.integer_bytes


def network_delay_seconds(packet_bytes: int, cfg: NetworkConfig) -> float:
    serialization_s = (packet_bytes * 8) / (cfg.bandwidth_mbps * 1_000_000)
    return serialization_s + (cfg.propagation_ms + cfg.queue_ms) / 1000.0


def evaluate_once(message: bytes, cfg: NetworkConfig):
    gray = gray_encode_bytes(message)
    keys = make_ecc_keys()

    # One LWE context for lattice-only (one row per Gray byte).
    lwe_only_context = make_lwe_context(len(gray))
    # Hybrid needs four masked ECC coordinates per input byte.
    hybrid_context = make_lwe_context(4 * len(gray))

    results = {}

    # ECC-only
    t0 = time.perf_counter()
    ecc_ct, ecc_enc_ops = ecc_encrypt(gray, keys)
    ecc_enc_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    ecc_gray, ecc_dec_ops = ecc_decrypt(ecc_ct, keys)
    ecc_dec_s = time.perf_counter() - t0
    ecc_plain = gray_decode_bytes(ecc_gray)
    ecc_packet_bytes = serialize_integer_vector_count(4 * len(message), cfg)
    results["ECC-only"] = {
        "enc_s": ecc_enc_s, "dec_s": ecc_dec_s,
        "ops": ecc_enc_ops + ecc_dec_ops,
        "packet_bytes": ecc_packet_bytes, "recovered": ecc_plain,
    }

    # Lattice-only: GGC values are additively masked by the toy LWE layer.
    t0 = time.perf_counter()
    lwe_ct, lwe_masks_used, lwe_enc_ops = lwe_encrypt(gray, lwe_only_context)
    lwe_enc_s = time.perf_counter() - t0
    t0 = time.perf_counter()
    lwe_gray, lwe_dec_ops = lwe_decrypt(
        lwe_ct, lwe_masks_used, lwe_only_context.modulus
    )
    lwe_dec_s = time.perf_counter() - t0
    lwe_plain = gray_decode_bytes(lwe_gray)
    lwe_packet_bytes = serialize_integer_vector_count(len(message), cfg)
    results["Lattice-only"] = {
        "enc_s": lwe_enc_s, "dec_s": lwe_dec_s,
        "ops": lwe_enc_ops + lwe_dec_ops,
        "packet_bytes": lwe_packet_bytes, "recovered": lwe_plain,
    }

    # Hybrid: ECC encrypt first, then LWE-mask all four coordinates per byte.
    t0 = time.perf_counter()
    hybrid_ecc_ct, hybrid_ecc_ops = ecc_encrypt(gray, keys)
    flat_ecc = [coordinate for item in hybrid_ecc_ct for coordinate in item]
    hybrid_ct, hybrid_masks_used, hybrid_lwe_enc_ops = lwe_encrypt(
        flat_ecc, hybrid_context
    )
    hybrid_enc_s = time.perf_counter() - t0

    t0 = time.perf_counter()
    unmasked, hybrid_lwe_dec_ops = lwe_decrypt(
        hybrid_ct, hybrid_masks_used, hybrid_context.modulus
    )
    recovered_points = [
        tuple(unmasked[i:i + 4])
        for i in range(0, len(unmasked), 4)
    ]
    hybrid_gray, hybrid_ecc_dec_ops = ecc_decrypt(recovered_points, keys)
    hybrid_dec_s = time.perf_counter() - t0
    hybrid_plain = gray_decode_bytes(hybrid_gray)
    hybrid_packet_bytes = serialize_integer_vector_count(4 * len(message), cfg)
    results["Hybrid ECC+LWE"] = {
        "enc_s": hybrid_enc_s, "dec_s": hybrid_dec_s,
        "ops": hybrid_ecc_ops + hybrid_lwe_enc_ops
               + hybrid_ecc_dec_ops + hybrid_lwe_dec_ops,
        "packet_bytes": hybrid_packet_bytes, "recovered": hybrid_plain,
    }

    for name, row in results.items():
        if row["recovered"] != message:
            raise AssertionError(f"{name} failed to recover the original message")
        row["network_s"] = network_delay_seconds(row["packet_bytes"], cfg)
        row["compute_s"] = row["enc_s"] + row["dec_s"]
        row["end_to_end_s"] = row["compute_s"] + row["network_s"]
        row["plain_bytes"] = len(message)
        row["comm_overhead_bytes"] = row["packet_bytes"] - len(message)
        row["comm_overhead_pct"] = (
            100 * row["comm_overhead_bytes"] / len(message)
        )
        row["throughput_mbps"] = (
            len(message) * 8 / row["end_to_end_s"] / 1_000_000
            if row["end_to_end_s"] > 0 else 0.0
        )
        # mW*s = mJ; nJ/bit * bits / 1e6 = mJ.
        compute_energy_mj = cfg.compute_power_mw * row["compute_s"]
        tx_energy_mj = (
            cfg.tx_energy_nj_per_bit * row["packet_bytes"] * 8 / 1_000_000
        )
        row["compute_energy_mj"] = compute_energy_mj
        row["tx_energy_mj"] = tx_energy_mj
        row["total_energy_mj"] = compute_energy_mj + tx_energy_mj

    return results


def mean_metrics(samples):
    metric_keys = [
        "enc_s", "dec_s", "network_s", "compute_s", "end_to_end_s",
        "throughput_mbps", "comm_overhead_bytes", "comm_overhead_pct",
        "compute_energy_mj", "tx_energy_mj", "total_energy_mj", "ops",
        "packet_bytes",
    ]
    averaged = {}
    for name in samples[0]:
        averaged[name] = {
            key: statistics.mean(sample[name][key] for sample in samples)
            for key in metric_keys
        }
    return averaged


def print_results(averaged, message: bytes, repeats: int, cfg: NetworkConfig):
    print("\n" + "=" * 112)
    print("IoMT PERFORMANCE COMPARISON: ECC-ONLY vs LATTICE-ONLY vs HYBRID ECC+LWE")
    print("=" * 112)
    print(f"Payload: {len(message)} bytes | Repetitions: {repeats}")
    print(
        f"Network assumptions: {cfg.bandwidth_mbps:g} Mbps, "
        f"{cfg.propagation_ms:g} ms propagation, {cfg.queue_ms:g} ms queue"
    )
    print("All times/energy are simulation estimates or measured Python timings.")
    print("-" * 112)
    header = (
        f"{'Algorithm':<19} {'Enc(ms)':>10} {'Dec(ms)':>10} "
        f"{'Net(ms)':>10} {'Ops(est.)':>12} {'Packet(B)':>10} "
        f"{'Overhead%':>10} {'Throughput':>12} {'Energy(mJ)':>12}"
    )
    print(header)
    print("-" * 112)
    for name, row in averaged.items():
        print(
            f"{name:<19} {row['enc_s']*1000:>10.3f} "
            f"{row['dec_s']*1000:>10.3f} {row['network_s']*1000:>10.3f} "
            f"{row['ops']:>12.1f} {row['packet_bytes']:>10.1f} "
            f"{row['comm_overhead_pct']:>10.1f} "
            f"{row['throughput_mbps']:>9.5f} Mb/s "
            f"{row['total_energy_mj']:>12.6f}"
        )
    print("-" * 112)
    print("Computational overhead is reported as an estimated primitive-operation")
    print("count; encryption/decryption time is measured on this Python machine.")
    print("Energy uses the configurable compute-power and radio-energy assumptions.")
    print("Communication overhead includes the modeled 32-byte packet header.")
    print("=" * 112)


def save_csv(averaged, output_file: str):
    fields = [
        "algorithm", "encryption_ms", "decryption_ms", "network_delay_ms",
        "compute_time_ms", "end_to_end_ms", "estimated_operations",
        "packet_bytes", "communication_overhead_bytes",
        "communication_overhead_percent", "throughput_mbps",
        "compute_energy_mj", "transmission_energy_mj", "total_energy_mj",
    ]
    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        for name, row in averaged.items():
            writer.writerow({
                "algorithm": name,
                "encryption_ms": row["enc_s"] * 1000,
                "decryption_ms": row["dec_s"] * 1000,
                "network_delay_ms": row["network_s"] * 1000,
                "compute_time_ms": row["compute_s"] * 1000,
                "end_to_end_ms": row["end_to_end_s"] * 1000,
                "estimated_operations": row["ops"],
                "packet_bytes": row["packet_bytes"],
                "communication_overhead_bytes": row["comm_overhead_bytes"],
                "communication_overhead_percent": row["comm_overhead_pct"],
                "throughput_mbps": row["throughput_mbps"],
                "compute_energy_mj": row["compute_energy_mj"],
                "transmission_energy_mj": row["tx_energy_mj"],
                "total_energy_mj": row["total_energy_mj"],
            })


def main():
    parser = argparse.ArgumentParser(
        description="Evaluate the toy IoMT GGC/ECC/LWE algorithms and metrics."
    )
    parser.add_argument("--message", default="IoMT test message",
                        help="ASCII/UTF-8 message payload (default: IoMT test message)")
    parser.add_argument("--repeats", type=int, default=10,
                        help="number of independent trials (default: 10)")
    parser.add_argument("--bandwidth-mbps", type=float, default=1.0)
    parser.add_argument("--propagation-ms", type=float, default=10.0)
    parser.add_argument("--queue-ms", type=float, default=1.0)
    parser.add_argument("--compute-power-mw", type=float, default=250.0)
    parser.add_argument("--tx-energy-nj-per-bit", type=float, default=50.0)
    parser.add_argument("--csv", default="iomt_performance_results.csv",
                        help="CSV output path")
    args = parser.parse_args()

    if args.repeats < 1:
        parser.error("--repeats must be at least 1")
    if args.bandwidth_mbps <= 0:
        parser.error("--bandwidth-mbps must be greater than zero")
    if min(args.propagation_ms, args.queue_ms,
           args.compute_power_mw, args.tx_energy_nj_per_bit) < 0:
        parser.error("delay, power, and energy parameters cannot be negative")

    message = args.message.encode("utf-8")
    if not message:
        parser.error("message cannot be empty")
    if len(message) > 256:
        parser.error("toy ECC demo supports at most 256 UTF-8 bytes")

    cfg = NetworkConfig(
        bandwidth_mbps=args.bandwidth_mbps,
        propagation_ms=args.propagation_ms,
        queue_ms=args.queue_ms,
        compute_power_mw=args.compute_power_mw,
        tx_energy_nj_per_bit=args.tx_energy_nj_per_bit,
    )

    samples = []
    for _ in range(args.repeats):
        samples.append(evaluate_once(message, cfg))

    averaged = mean_metrics(samples)
    print_results(averaged, message, args.repeats, cfg)
    save_csv(averaged, args.csv)
    print(f"\nCSV results saved to: {Path(args.csv).resolve()}")
    print("\nRecovered-message validation: PASSED for all three algorithms.")
    print("Research note: replace toy ECC/LWE constructions before any security claim.")


if __name__ == "__main__":
    main()
