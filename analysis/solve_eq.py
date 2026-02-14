#!/usr/bin/env python

from claripy import BVS, BVV, Solver, Or, RotateLeft, RotateRight, And

s=Solver(timeout=1728000000, max_memory=110 * 1024**3)

tgt = BVS('tgt', 8, explicit_name='tgt')
dep = tgt ^ (tgt << 1)
sol = s.eval(tgt, 10, extra_constraints=[dep==11])
print([f"{x:02x}" for x in sol])
