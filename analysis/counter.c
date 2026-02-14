#include <stdio.h>

int main(void) {
  for(unsigned long i=0;i < (1UL << 56); i++);
  return 0;
}
