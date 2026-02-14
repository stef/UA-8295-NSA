#!/usr/bin/env python

"""
  for(int round = 0; round < 8; round++) {

    // update control variable
    for(int i=(ctrlvar_iter_ctrl & 0x80)?5:2;i!=0; i--) { // 1e35, 1e3b, 1e59
      // ctrlvar_iter_ctrl has this binary value: 10011100 so 4x2
      // and 4x5 iterations
      cf = BITv(ctrlvar[3],4); // 1e44
      TRACE(0x1e46);
      for(int j=0; j<7; j++) {
        ctrlvar[j] = rrc(ctrlvar[j], cf, &cf); // 1e4a
        TRACE(0x1e4e);
      } // 1e4e
      TRACE(0x1e57);
      ctrlvar[3] = assign_bit(ctrlvar[3],cf,3); // 1e57
    }
    // rotate ctrlvar_iter_ctrl left
    ctrlvar_iter_ctrl = ctrlvar_iter_ctrl << 1 | ctrlvar_iter_ctrl >> 7; // 1e5c .. 1e5f
"""

def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return [obj[i:i+n] for i in range(0, len(obj), n)]

allchars=list(chr(x) for x in range(ord('a'),ord('z')+1))
allchars.extend(list(chr(x) for x in range(ord('A'),ord('Z')+1)))
allchars.extend(list(chr(x) for x in range(ord('0'),ord('9')+1)))
allchars.extend(list(chr(x) for x in range(0x1d400,0x1d467+1)))

ctrlvar = split_by_n(allchars[:7*8], 8)

print(f"ctrlvar {list(''.join(x) for x in ctrlvar)}")
ctrlvar_iter_ctrl = 0x9c
iters =[0x9c]
for round in range(8):
    for i in range(5 if ctrlvar_iter_ctrl & 0x80 else 2):
        cf = ctrlvar[3][3] # 4 originally
        for j in range(7):
            tbit = cf
            cf = ctrlvar[j][7]
            ctrlvar[j] = [tbit] + ctrlvar[j][:-1]
        ctrlvar[3][4] = cf # 4 was originally 3 but bits are reversed
    ctrlvar_iter_ctrl = ((ctrlvar_iter_ctrl << 1) | (ctrlvar_iter_ctrl >> 7)) & 0xff
    iters.append(ctrlvar_iter_ctrl)
    print(f"ctrlvar {list(''.join(x) for x in ctrlvar)}")

for i in iters:
    print(f"ctlrvar_iter_ctrl {i:02x} ({i:08b})")

