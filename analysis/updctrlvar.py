#!/usr/bin/env python

def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return list(obj[i:i+n] for i in range(0, len(obj), n))

allchars = list(reversed(range(7*8)))
ctrlv=split_by_n(allchars[:7*8], 8)

#print("cv", ctrlv)

# 1e35..1e57
for i in range(5):
  CY = ctrlv[3][7-4]
  for j in range(7):
    # rrc a
    tbit = CY
    CY = ctrlv[j][7]
    ctrlv[j] = [tbit] + ctrlv[j][:-1]
  ctrlv[3][7-3]=CY

print("cv", ctrlv)

allchars = list(reversed(range(7*8)))
ctrlv=split_by_n(allchars[:7*8], 8)

#print("cv", ctrlv)

# 1e35..1e57
for i in range(2):
  CY = ctrlv[3][7-4]
  for j in range(7):
    # rrc a
    tbit = CY
    CY = ctrlv[j][7]
    ctrlv[j] = [tbit] + ctrlv[j][:-1]
  ctrlv[3][7-3]=CY

print("cv", ctrlv)
