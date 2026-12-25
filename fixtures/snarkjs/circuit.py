#!/usr/bin/env python3
"""Write the test circuit (.r1cs) and its witness (.wtns) without circom.

    public  c, d      private a, b, unused
    a * b = c
    c * c = d - a

`unused` appears in no constraint, so its key points are the identity.
"""
import struct
import sys

PRIMES = {
    "bn128": 21888242871839275222246405745257275088548364400416034343698204186575808495617,
    "bls12-381": 52435875175126190479447740508185965837690552500527637822603658699938581184513,
}


def u32(v):
    return struct.pack("<I", v)


def u64(v):
    return struct.pack("<Q", v)


def section(kind, data):
    return u32(kind) + u64(len(data)) + data


curve, out = sys.argv[1], sys.argv[2]
p = PRIMES[curve]
prime = p.to_bytes(32, "little")


def fr(v):
    return (v % p).to_bytes(32, "little")


def lc(*terms):
    return u32(len(terms)) + b"".join(u32(wire) + fr(v) for wire, v in terms)


ONE, C, D, A, B, UNUSED = range(6)
constraints = [
    (lc((A, 1)), lc((B, 1)), lc((C, 1))),
    (lc((C, 1)), lc((C, 1)), lc((D, 1), (A, -1))),
]
# n8, prime, nWires, nPubOut, nPubIn, nPrvIn, nLabels, mConstraints
header = u32(32) + prime + u32(6) + u32(2) + u32(0) + u32(3) + u64(6) + u32(len(constraints))
with open(out + ".r1cs", "wb") as f:
    f.write(b"r1cs" + u32(1) + u32(3))
    f.write(section(1, header))
    f.write(section(2, b"".join(a + b + c for a, b, c in constraints)))
    f.write(section(3, b"".join(u64(i) for i in range(6))))

a, b, unused = 3, 4, 99
c = a * b
witness = [1, c, c * c + a, a, b, unused]
with open(out + ".wtns", "wb") as f:
    f.write(b"wtns" + u32(2) + u32(2))
    f.write(section(1, u32(32) + prime + u32(len(witness))))
    f.write(section(2, b"".join(fr(v) for v in witness)))
