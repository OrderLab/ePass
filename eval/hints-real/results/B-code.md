# Does the original program run? Loaded code and test runs with and without records

Pipeline records: 127 programs load with and without their records; xlated program and JIT image size identical in 127.


Earlier measurement's record sets through the same pipeline: 44 programs load both ways; identical in 42.

* bcf100u__bcf000: xlated 3668 -> 3703, jited 18750 -> 18946
* bcf100u__bcf001: xlated 3668 -> 3703, jited 18740 -> 18936

Test runs (`epass-tune --run-hints --diff`, guest with one CPU): of 181 programs with records, 45 have a program type with a side-effect-free test run; on the 42 differential inputs, return value and output packet are identical with and without the records on every input in 45, and the map contents after the runs in 45.
