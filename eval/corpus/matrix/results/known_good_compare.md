| suite | 7.2.8 known-good | 6.12 known-good | in both | 7.2.8-only: source not in 6.12 tree | 7.2.8-only: ref does not compile (6.12 headers) | 7.2.8-only: rejected / load error on 6.12 | 7.2.8-only: program absent from the 6.12 version of the source | 7.2.8-only: object not loadable in the 6.12 run (veristat crash / open error) | 6.12-only: failed on 7.2.8 run, accepted on 6.12 | 6.12-only: source not in the 7.2.8 tree | 6.12-only: not compiled in the 7.2.8 run (7.2.8 headers) | 6.12-only: program absent from the 7.2.8 version of the source | 6.12-only: object not loadable in the 7.2.8 run |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| st | 2488 | 2029 | 1644 | 526 | 0 | 32 | 278 | 8 | 244 | 12 | 91 | 13 | 25 |
| bcc | 260 | 300 | 260 | 0 | 0 | 0 | 0 | 0 | 40 | 0 | 0 | 0 | 0 |
| xdptools | 93 | 97 | 93 | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 | 0 |
| xdptut | 28 | 29 | 28 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| lbb | 19 | 24 | 19 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 4 | 0 | 0 |
| eptp | 32 | 38 | 31 | 0 | 0 | 1 | 0 | 0 | 3 | 0 | 4 | 0 | 0 |
| epbt | 28 | 28 | 27 | 0 | 0 | 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| scx | 1 | 100 | 1 | 0 | 0 | 0 | 0 | 0 | 67 | 0 | 0 | 0 | 32 |
| **total** | 2949 | 2645 | 2103 | 526 | 0 | 34 | 278 | 8 | 361 | 12 | 99 | 13 | 57 |
