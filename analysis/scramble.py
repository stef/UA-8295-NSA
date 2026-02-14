#!/usr/bin/env python

def split_by_n(obj, n):
  # src https://stackoverflow.com/questions/9475241/split-string-every-nth-character
  return list(obj[i:i+n] for i in range(0, len(obj), n))

allchars=list(chr(x) for x in range(ord('a'),ord('z')+1))
allchars.extend(list(chr(x) for x in range(ord('A'),ord('Z')+1)))
allchars.extend(list(chr(x) for x in range(ord('0'),ord('9')+1)))
allchars.extend(list(chr(x) for x in range(0x1d400,0x1d467+1)))
symbols = list('!#$%&()*+,-./:;<=>?@[]^_`{|}~')

intmem4abc = split_by_n(symbols[:3*8], 8)
grp5=split_by_n(allchars[:9*8], 8)

print("i4ac", ' '.join(''.join(x) for x in intmem4abc))
print("5grp", ' '.join(''.join(x) for x in grp5))

output = []
for triple in split_by_n(grp5,3):
  for i in range(3):
    tmp = triple[i]
    intmem4abc[i]=tmp
  CY=' '
  r0 = 0
  for i in range(5):
    for j in range(4):
      # xchg a,intmemabc[r0]
      tmp1 = tmp
      tmp = intmem4abc[r0]
      intmem4abc[r0] = tmp1
      # rrc a
      tbit = CY
      CY = tmp[7]
      tmp = [tbit] + tmp[:-1]
      # xchg a,intmemabc[r0]
      tmp1 = tmp
      tmp = intmem4abc[r0]
      intmem4abc[r0] = tmp1
      # rlc a
      tbit = CY
      CY = tmp[0]
      tmp = tmp[1:] + [tbit]

      r0 = (r0 + 1) % 3
      CY = '#' if r0 != 0 else ' '
    print([' ',' '] + tmp[2:])
    output.append([' ', ' '] + tmp[2:])

# some bits are repeated, which how often see this:
# [(30, ' '), (3, '𝐉'), (3, 'x'), (3, 'V'), (2, '𝐈'), (2, '𝐆'), (2, '𝐅'), (2, 'w'), (2, 'u'), (2, 't'), (2, 'n'), (2, 'm'), (2, 'g'), (2, 'f'), (2, 'c'), (2, 'Y'), (2, 'U'), (2, 'S'), (2, 'R'), (2, 'L'), (2, 'K'), (2, 'E'), (2, 'D'), (2, 'A'), (2, '9'), (2, '8'), (2, '2'), (2, '1'), (1, '𝐇'), (1, '𝐄'), (1, '𝐁'), (1, '𝐀'), (1, 'z'), (1, 'v'), (1, 's'), (1, 'p'), (1, 'o'), (1, 'l'), (1, 'k'), (1, 'j'), (1, 'h'), (1, 'e'), (1, 'd'), (1, 'b'), (1, 'Z'), (1, 'X'), (1, 'T'), (1, 'Q'), (1, 'N'), (1, 'M'), (1, 'J'), (1, 'I'), (1, 'H'), (1, 'F'), (1, 'C'), (1, 'B'), (1, '7'), (1, '6'), (1, '5'), (1, '3'), (1, '0')]

print("\n decode\n")
CY = '0'
d = 0
for _ in range(len(output)//5):
  r0 = 0
  for i in range(5):
      tmp = output[d]
      if(tmp!=0xfe): d+=1
      # tmp--
      tmp = tmp[4:]+tmp[:4]
      CY = '#'
      for j in range(4):
        # rlc a
        tbit = CY
        CY = tmp[0]
        tmp = tmp[1:] + [tbit]
        # xchg a,intmemabc[r0]
        tmp1 = tmp
        tmp = intmem4abc[r0]
        intmem4abc[r0] = tmp1
        # rrc a
        tbit = CY
        CY = tmp[7]
        tmp = [tbit] + tmp[:-1]
        # xchg a,intmemabc[r0]
        tmp1 = tmp
        tmp = intmem4abc[r0]
        intmem4abc[r0] = tmp1
        r0 = (r0 + 1) % 3
        CY = '#' if r0 != 0 else ' '
  for i in range(3):
      tmp = intmem4abc[i]
      if(i==2):
        # rrc a
        tbit = " "
        CY = tmp[7]
        tmp = [tbit] + tmp[:-1]
      else:
        CY='#'
      # rrc a
      tbit = CY
      CY = tmp[7]
      tmp = [tbit] + tmp[:-1]
      output.append([' ', ' '] + tmp[2:])
      print(output[-1])
