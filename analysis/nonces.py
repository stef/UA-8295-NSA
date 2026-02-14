#!/usr/bin/env python

nonces = [
    "BAMLK",
    "HCAMM",
    "EGLLA",
    "LEEIC",
    "JDMNJ"]

nonces = [[ord(c) & 0x3f for c in n] for n in nonces]
for n in nonces:
    print(n)
    print('\t',[(n[i-1] + 11) & 0xf for i in range(1,5)])
    print('\t',[(n[i-1] - n[i]) & 0xf for i in range(1,5)])
    print('\t',[(n[i] - n[i-1]) & 0xf for i in range(1,5)])

