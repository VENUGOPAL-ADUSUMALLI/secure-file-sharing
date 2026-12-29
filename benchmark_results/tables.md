# Benchmark results

Run 2026-12-28 07:35:03 · profile `standard` · Python 3.11.18 · 2 CPUs · Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39

**How to read these.** Client and server ran in one process on one machine, so times are compute and local storage only — there is no network in them. `bytes sent` and `requests` show what a network would add to. Absolute times depend on the machine; how each cost *grows* is the result.

## Revoking one member, by group size

Small file (4 KiB), so this is the cost of re-keying, not of re-encrypting.

Time (ms):

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 53.2 | 69.4 | 8.3 | 60.5 |
| 16 | 55.2 | 50.3 | 8.1 | 148.3 |
| 64 | 62.7 | 53.4 | 8.3 | 506.6 |
| 256 | 90.3 | 65.4 | 9.0 | 1,916.4 |
| 1024 | 243.9 | 113.3 | 9.7 | — |

Key operations performed by the owner:

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 3 | 4 | 0 | 3 |
| 16 | 15 | 8 | 0 | 15 |
| 64 | 63 | 12 | 0 | 63 |
| 256 | 255 | 16 | 0 | 255 |
| 1024 | 1,023 | 20 | 0 | — |

Bytes sent to the server:

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 6,982 | 6,298 | 44 | 11,306 |
| 16 | 11,399 | 6,703 | 45 | 26,920 |
| 64 | 29,063 | 7,114 | 45 | 89,464 |
| 256 | 99,720 | 7,532 | 46 | 339,578 |
| 1024 | 382,345 | 7,955 | 47 | — |

## Adding one member, by group size

Time (ms):

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 50.7 | 52.2 | 12.0 | 19.8 |
| 16 | 50.9 | 51.3 | 12.9 | 20.1 |
| 64 | 51.1 | 53.9 | 11.9 | 22.3 |
| 256 | 54.9 | 65.6 | 13.9 | 26.2 |
| 1024 | 65.0 | 113.4 | 13.7 | — |

## Reading the file, by group size

Time (ms):

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 43.8 | 46.3 | 5.4 | 50.0 |
| 16 | 43.5 | 43.4 | 5.2 | 50.6 |
| 64 | 43.5 | 43.8 | 5.3 | 49.5 |
| 256 | 45.3 | 44.3 | 5.5 | 49.6 |
| 1024 | 50.4 | 46.1 | 5.2 | — |

## Uploading (creating the group), by group size

Time (ms):

| Group size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 12.2 | 9.3 | 37.4 | 116.4 |
| 16 | 10.6 | 11.2 | 149.1 | 317.6 |
| 64 | 17.9 | 20.9 | 605.5 | 1,204.8 |
| 256 | 45.9 | 60.1 | 2,687.4 | 5,481.8 |
| 1024 | 145.1 | 212.4 | 9,664.3 | — |

## Revoking one member, by file size

Group of 8. Time (seconds):

| File size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 0.077 | 0.073 | 0.008 | 0.112 |
| 16 MiB | 0.256 | 0.251 | 0.009 | 0.297 |
| 64 MiB | 0.834 | 0.829 | 0.009 | 0.865 |
| 256 MiB | 3.275 | 3.390 | 0.013 | 3.339 |

## Uploading, by file size

Group of 8. Time (seconds):

| File size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 0.031 | 0.028 | 0.087 | 0.191 |
| 16 MiB | 0.199 | 0.189 | 0.252 | 0.383 |
| 64 MiB | 0.715 | 0.716 | 0.786 | 0.884 |
| 256 MiB | 2.830 | 3.179 | 2.986 | 3.064 |

## Reading, by file size

Group of 8. Time (seconds):

| File size | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 MiB | 0.047 | 0.047 | 0.010 | 0.054 |
| 16 MiB | 0.062 | 0.062 | 0.025 | 0.070 |
| 64 MiB | 0.118 | 0.117 | 0.081 | 0.122 |
| 256 MiB | 0.498 | 0.354 | 0.378 | 0.326 |

## Proxy re-encryption split across proxies

Time (ms). A reader needs cfrags from T of the N proxies; a revocation tells every proxy to delete its fragment.

| Split | Share | Read | Revoke | Revoke requests |
| ---: | ---: | ---: | ---: | ---: |
| 1-of-1 | 12.1 | 5.2 | 8.4 | 2 |
| 2-of-3 | 26.6 | 13.3 | 19.8 | 4 |
| 3-of-5 | 38.9 | 16.9 | 27.9 | 6 |
| 5-of-5 | 40.2 | 25.7 | 28.6 | 6 |

## Giving one new person access to F existing files

Time (ms). Naive, tree and PRE share file by file. ABE files were uploaded under a policy, so the newcomer is issued one key.

| Files | Naive | Key tree | PRE | ABE |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 50.2 | 51.5 | 11.4 | 17.0 |
| 4 | 201.0 | 202.9 | 46.4 | 18.1 |
| 16 | 819.4 | 832.5 | 197.5 | 18.2 |
| 64 | 3,546.6 | 3,375.3 | 783.4 | 17.9 |
