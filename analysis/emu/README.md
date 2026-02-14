# Files and directories

 - `emu-0x3102.py`: using the python emulator runs, traces and instruments the code starting at 0x3102 until it hits 0x64f it tests the "OBSERVER X,Y=#" short message template input and related processing into the message
 - `emu-keyid.py`: using the python emulator initializes a key and prints the output of sbt() for this input
 - `emu-timer-1ba8.py`: using the python emulator checks the steps between calls to read the timer for the nonce generation
 - `emu2816.py`: very minimalistic use of python emulator, testing the function at 0x2816
 - `check-state.py`: traces the changes of the internal state
