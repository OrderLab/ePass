# Records found for one build, used unchanged in another (key: function + offset)

Sources: the sections written by the pipeline for 16 tracexec objects (the four big programs each); targets: all 30 builds (3 commits x 5 clang versions x release/debug), the source itself as a control.

| source -> target | program loads | stock rejects | loads that sent records | records placed | a record applied | repaired | improved (>= 2 %) | unchanged (= stock) | target has its own search result / as good as it | fell back (2 loads) | lost |
|---|---|---|---|---|---|---|---|---|---|---|---|
| same build (control) | 64 | 56 | 64 | 160 | 64 | 56 | 8 | 0 | 64 / 64 | 0 | 0 |
| same commit and compiler, other flavour | 64 | 56 | 0 | 0 | 0 | 0 | 0 | 64 | 64 / 0 | 0 | 0 |
| same commit and flavour, other compiler | 256 | 104 | 64 | 64 | 40 | 0 | 40 | 216 | 256 / 0 | 0 | 0 |
| same commit, other compiler and flavour | 256 | 104 | 24 | 56 | 24 | 0 | 8 | 248 | 256 / 0 | 0 | 0 |
| other commit, same flavour | 640 | 288 | 256 | 384 | 208 | 96 | 112 | 432 | 640 / 76 | 0 | 0 |
| other commit, other flavour | 640 | 288 | 48 | 112 | 48 | 0 | 16 | 624 | 640 / 0 | 0 | 0 |
| all transfers (source != target) | 1856 | 840 | 392 | 616 | 320 | 96 | 176 | 1584 | 1856 / 76 | 0 | 0 |
