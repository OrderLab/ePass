### A arena: p_deref1 (7 bytecode lines)
```
    1299:	r2 = *(u64 *)(r1 + 0x10)
    1300:	r3 = 0x0 ll
    1302:	r2 = addr_space_cast(r2, 0x0, 0x1)
    1303:	r2 = *(u64 *)(r2 + 0x10)
    1304:	*(u64 *)(r1 + 0x20) = r2
    1305:	w0 = 0x0
    1306:	exit
```

### A arena: p_deref4 (13 bytecode lines)
```
    1307:	r2 = *(u64 *)(r1 + 0x10)
    1308:	r3 = 0x0 ll
    1310:	r2 = addr_space_cast(r2, 0x0, 0x1)
    1311:	r3 = *(u64 *)(r2 + 0x10)
    1312:	r4 = *(u64 *)(r2 + 0x18)
    1313:	r4 += r3
    1314:	r3 = *(u64 *)(r2 + 0x0)
    1315:	r4 += r3
    1316:	r2 = *(u64 *)(r2 + 0x8)
    1317:	r4 += r2
    1318:	*(u64 *)(r1 + 0x20) = r4
    1319:	w0 = 0x0
    1320:	exit
```

### B heap direct (clang CSE): p_deref1 (8 bytecode lines)
```
    1117:	r2 = *(u64 *)(r1 + 0x10)
    1118:	r2 &= 0x7fffff
    1119:	r3 = 0x0 ll
    1121:	r3 += r2
    1122:	r2 = *(u64 *)(r3 + 0x10)
    1123:	*(u64 *)(r1 + 0x20) = r2
    1124:	w0 = 0x0
    1125:	exit
```

### B heap direct (clang CSE): p_deref4 (14 bytecode lines)
```
    1126:	r2 = *(u64 *)(r1 + 0x10)
    1127:	r2 &= 0x7fffff
    1128:	r3 = 0x0 ll
    1130:	r3 += r2
    1131:	r2 = *(u64 *)(r3 + 0x10)
    1132:	r4 = *(u64 *)(r3 + 0x18)
    1133:	r4 += r2
    1134:	r2 = *(u64 *)(r3 + 0x0)
    1135:	r4 += r2
    1136:	r2 = *(u64 *)(r3 + 0x8)
    1137:	r4 += r2
    1138:	*(u64 *)(r1 + 0x20) = r4
    1139:	w0 = 0x0
    1140:	exit
```

### B no-CSE (a pass that rewrites each access alone): p_deref1 (8 bytecode lines)
```
    1399:	r2 = *(u64 *)(r1 + 0x10)
    1400:	r3 = 0x0 ll
    1402:	r2 &= 0x7fffff
    1403:	r3 += r2
    1404:	r2 = *(u64 *)(r3 + 0x10)
    1405:	*(u64 *)(r1 + 0x20) = r2
    1406:	w0 = 0x0
    1407:	exit
```

### B no-CSE (a pass that rewrites each access alone): p_deref4 (26 bytecode lines)
```
    1408:	r2 = *(u64 *)(r1 + 0x10)
    1409:	r4 = r2
    1410:	r4 &= 0x7fffff
    1411:	r3 = 0x0 ll
    1413:	r5 = 0x0 ll
    1415:	r5 += r4
    1416:	r5 = *(u64 *)(r5 + 0x10)
    1417:	r4 = r2
    1418:	r4 &= 0x7fffff
    1419:	r0 = 0x0 ll
    1421:	r0 += r4
    1422:	r4 = *(u64 *)(r0 + 0x18)
    1423:	r4 += r5
    1424:	r5 = r2
    1425:	r5 &= 0x7fffff
    1426:	r0 = 0x0 ll
    1428:	r0 += r5
    1429:	r5 = *(u64 *)(r0 + 0x0)
    1430:	r4 += r5
    1431:	r2 &= 0x7fffff
    1432:	r3 += r2
    1433:	r2 = *(u64 *)(r3 + 0x8)
    1434:	r4 += r2
    1435:	*(u64 *)(r1 + 0x20) = r4
    1436:	w0 = 0x0
    1437:	exit
```

### C array lookup, verifier-inlined: p_deref1 (19 bytecode lines)
```
    2445:	r6 = r1
    2446:	r7 = *(u64 *)(r6 + 0x10)
    2447:	r7 += 0x10
    2448:	r1 = r7
    2449:	r1 >>= 0x5
    2450:	*(u32 *)(r10 - 0x4) = w1
    2451:	r2 = r10
    2452:	r2 += -0x4
    2453:	r1 = 0x0 ll
    2455:	call 0x1
    2456:	if r0 != 0x0 goto +0x2 <p_deref1+0x70>
    2457:	w0 = -0xe
    2458:	goto +0x5 <p_deref1+0x98>
    2459:	r7 &= 0x18
    2460:	r0 += r7
    2461:	r1 = *(u64 *)(r0 + 0x0)
    2462:	*(u64 *)(r6 + 0x20) = r1
    2463:	w0 = 0x0
    2464:	exit
```

### C array lookup, verifier-inlined: p_deref4 (65 bytecode lines)
```
    2465:	r6 = r1
    2466:	r7 = *(u64 *)(r6 + 0x10)
    2467:	r8 = r7
    2468:	r8 += 0x10
    2469:	r1 = r8
    2470:	r1 >>= 0x5
    2471:	*(u32 *)(r10 - 0x4) = w1
    2472:	r2 = r10
    2473:	r2 += -0x4
    2474:	r1 = 0x0 ll
    2476:	call 0x1
    2477:	if r0 != 0x0 goto +0x2 <p_deref4+0x78>
    2478:	w0 = -0xe
    2479:	exit
    2480:	r8 &= 0x18
    2481:	r0 += r8
    2482:	r8 = *(u64 *)(r0 + 0x0)
    2483:	r9 = r7
    2484:	r9 += 0x18
    2485:	r1 = r9
    2486:	r1 >>= 0x5
    2487:	*(u32 *)(r10 - 0x4) = w1
    2488:	r2 = r10
    2489:	r2 += -0x4
    2490:	r1 = 0x0 ll
    2492:	call 0x1
    2493:	if r0 != 0x0 goto +0x1 <p_deref4+0xf0>
    2494:	goto -0x11 <p_deref4+0x68>
    2495:	r9 &= 0x18
    2496:	r0 += r9
    2497:	r9 = *(u64 *)(r0 + 0x0)
    2498:	r1 = r7
    2499:	r1 >>= 0x5
    2500:	*(u32 *)(r10 - 0x4) = w1
    2501:	r2 = r10
    2502:	r2 += -0x4
    2503:	r1 = 0x0 ll
    2505:	call 0x1
    2506:	if r0 != 0x0 goto +0x1 <p_deref4+0x158>
    2507:	goto -0x1e <p_deref4+0x68>
    2508:	*(u64 *)(r10 - 0x10) = r8
    2509:	r1 = r7
    2510:	r1 &= 0x18
    2511:	r0 += r1
    2512:	r8 = *(u64 *)(r0 + 0x0)
    2513:	r7 += 0x8
    2514:	r1 = r7
    2515:	r1 >>= 0x5
    2516:	*(u32 *)(r10 - 0x4) = w1
    2517:	r2 = r10
    2518:	r2 += -0x4
    2519:	r1 = 0x0 ll
    2521:	call 0x1
    2522:	if r0 != 0x0 goto +0x1 <p_deref4+0x1d8>
    2523:	goto -0x2e <p_deref4+0x68>
    2524:	r1 = *(u64 *)(r10 - 0x10)
    2525:	r9 += r1
    2526:	r9 += r8
    2527:	r7 &= 0x18
    2528:	r0 += r7
    2529:	r1 = *(u64 *)(r0 + 0x0)
    2530:	r9 += r1
    2531:	*(u64 *)(r6 + 0x20) = r9
    2532:	w0 = 0x0
    2533:	goto -0x37 <p_deref4+0x70>
```

### C real helper call: p_deref1 (19 bytecode lines)
```
    2445:	r6 = r1
    2446:	r7 = *(u64 *)(r6 + 0x10)
    2447:	r7 += 0x10
    2448:	r1 = r7
    2449:	r1 >>= 0x5
    2450:	*(u32 *)(r10 - 0x4) = w1
    2451:	r2 = r10
    2452:	r2 += -0x4
    2453:	r1 = 0x0 ll
    2455:	call 0x1
    2456:	if r0 != 0x0 goto +0x2 <p_deref1+0x70>
    2457:	w0 = -0xe
    2458:	goto +0x5 <p_deref1+0x98>
    2459:	r7 &= 0x18
    2460:	r0 += r7
    2461:	r1 = *(u64 *)(r0 + 0x0)
    2462:	*(u64 *)(r6 + 0x20) = r1
    2463:	w0 = 0x0
    2464:	exit
```

### C real helper call: p_deref4 (65 bytecode lines)
```
    2465:	r6 = r1
    2466:	r7 = *(u64 *)(r6 + 0x10)
    2467:	r8 = r7
    2468:	r8 += 0x10
    2469:	r1 = r8
    2470:	r1 >>= 0x5
    2471:	*(u32 *)(r10 - 0x4) = w1
    2472:	r2 = r10
    2473:	r2 += -0x4
    2474:	r1 = 0x0 ll
    2476:	call 0x1
    2477:	if r0 != 0x0 goto +0x2 <p_deref4+0x78>
    2478:	w0 = -0xe
    2479:	exit
    2480:	r8 &= 0x18
    2481:	r0 += r8
    2482:	r8 = *(u64 *)(r0 + 0x0)
    2483:	r9 = r7
    2484:	r9 += 0x18
    2485:	r1 = r9
    2486:	r1 >>= 0x5
    2487:	*(u32 *)(r10 - 0x4) = w1
    2488:	r2 = r10
    2489:	r2 += -0x4
    2490:	r1 = 0x0 ll
    2492:	call 0x1
    2493:	if r0 != 0x0 goto +0x1 <p_deref4+0xf0>
    2494:	goto -0x11 <p_deref4+0x68>
    2495:	r9 &= 0x18
    2496:	r0 += r9
    2497:	r9 = *(u64 *)(r0 + 0x0)
    2498:	r1 = r7
    2499:	r1 >>= 0x5
    2500:	*(u32 *)(r10 - 0x4) = w1
    2501:	r2 = r10
    2502:	r2 += -0x4
    2503:	r1 = 0x0 ll
    2505:	call 0x1
    2506:	if r0 != 0x0 goto +0x1 <p_deref4+0x158>
    2507:	goto -0x1e <p_deref4+0x68>
    2508:	*(u64 *)(r10 - 0x10) = r8
    2509:	r1 = r7
    2510:	r1 &= 0x18
    2511:	r0 += r1
    2512:	r8 = *(u64 *)(r0 + 0x0)
    2513:	r7 += 0x8
    2514:	r1 = r7
    2515:	r1 >>= 0x5
    2516:	*(u32 *)(r10 - 0x4) = w1
    2517:	r2 = r10
    2518:	r2 += -0x4
    2519:	r1 = 0x0 ll
    2521:	call 0x1
    2522:	if r0 != 0x0 goto +0x1 <p_deref4+0x1d8>
    2523:	goto -0x2e <p_deref4+0x68>
    2524:	r1 = *(u64 *)(r10 - 0x10)
    2525:	r9 += r1
    2526:	r9 += r8
    2527:	r7 &= 0x18
    2528:	r0 += r7
    2529:	r1 = *(u64 *)(r0 + 0x0)
    2530:	r9 += r1
    2531:	*(u64 *)(r6 + 0x20) = r9
    2532:	w0 = 0x0
    2533:	goto -0x37 <p_deref4+0x70>
```

### D heap + per-object checks: p_deref1 (25 bytecode lines)
```
    2820:	r2 = *(u64 *)(r1 + 0x10)
    2821:	r3 = r2
    2822:	r3 >>= 0x2
    2823:	r3 &= 0x1ffff8
    2824:	r4 = 0x0 ll
    2826:	r4 += r3
    2827:	w0 = -0xe
    2828:	r3 = *(u64 *)(r4 + 0x0)
    2829:	r4 = r3
    2830:	r4 ^= r2
    2831:	r5 = 0xffffffff ll
    2833:	if r4 > r5 goto +0xd <p_deref1+0xd8>
    2834:	r3 <<= 0x20
    2835:	r3 >>= 0x20
    2836:	r4 = r2
    2837:	r4 &= 0x1f
    2838:	r4 += 0x18
    2839:	if r4 > r3 goto +0x7 <p_deref1+0xd8>
    2840:	r2 &= 0x7fffff
    2841:	r3 = 0x0 ll
    2843:	r3 += r2
    2844:	r2 = *(u64 *)(r3 + 0x10)
    2845:	*(u64 *)(r1 + 0x20) = r2
    2846:	w0 = 0x0
    2847:	exit
```

### D heap + per-object checks: p_deref4 (59 bytecode lines)
```
    2848:	r6 = *(u64 *)(r1 + 0x10)
    2849:	r3 = r6
    2850:	r3 >>= 0x2
    2851:	r3 &= 0x1ffff8
    2852:	r2 = 0x0 ll
    2854:	r2 += r3
    2855:	w0 = -0xe
    2856:	r5 = *(u64 *)(r2 + 0x0)
    2857:	r3 = r5
    2858:	r3 >>= 0x20
    2859:	r4 = r6
    2860:	r4 >>= 0x20
    2861:	if r3 != r4 goto +0x2e <p_deref4+0x1e0>
    2862:	r5 <<= 0x20
    2863:	r5 >>= 0x20
    2864:	r4 = r6
    2865:	r4 &= 0x1f
    2866:	r7 = r4
    2867:	r7 += 0x18
    2868:	if r7 > r5 goto +0x27 <p_deref4+0x1e0>
    2869:	r6 &= 0x7fffff
    2870:	r5 = 0x0 ll
    2872:	r5 += r6
    2873:	r6 = *(u64 *)(r5 + 0x10)
    2874:	r7 = *(u64 *)(r2 + 0x0)
    2875:	r8 = r7
    2876:	r8 >>= 0x20
    2877:	if r8 != r3 goto +0x1e <p_deref4+0x1e0>
    2878:	r8 = r4
    2879:	r8 |= 0x20
    2880:	r7 <<= 0x20
    2881:	r7 >>= 0x20
    2882:	if r8 > r7 goto +0x19 <p_deref4+0x1e0>
    2883:	r7 = *(u64 *)(r5 + 0x18)
    2884:	r8 = *(u64 *)(r2 + 0x0)
    2885:	r9 = r8
    2886:	r9 >>= 0x20
    2887:	if r9 != r3 goto +0x14 <p_deref4+0x1e0>
    2888:	r9 = r4
    2889:	r9 += 0x8
    2890:	r8 <<= 0x20
    2891:	r8 >>= 0x20
    2892:	if r9 > r8 goto +0xf <p_deref4+0x1e0>
    2893:	r8 = *(u64 *)(r5 + 0x0)
    2894:	r2 = *(u64 *)(r2 + 0x0)
    2895:	r9 = r2
    2896:	r9 >>= 0x20
    2897:	if r9 != r3 goto +0xa <p_deref4+0x1e0>
    2898:	r4 += 0x10
    2899:	r2 <<= 0x20
    2900:	r2 >>= 0x20
    2901:	if r4 > r2 goto +0x6 <p_deref4+0x1e0>
    2902:	r7 += r6
    2903:	r7 += r8
    2904:	r2 = *(u64 *)(r5 + 0x8)
    2905:	r7 += r2
    2906:	*(u64 *)(r1 + 0x20) = r7
    2907:	w0 = 0x0
    2908:	exit
```

### D checks elided (one check per object): p_deref1 (25 bytecode lines)
```
    2447:	r2 = *(u64 *)(r1 + 0x10)
    2448:	r3 = r2
    2449:	r3 >>= 0x2
    2450:	r3 &= 0x1ffff8
    2451:	r4 = 0x0 ll
    2453:	r4 += r3
    2454:	w0 = -0xe
    2455:	r3 = *(u64 *)(r4 + 0x0)
    2456:	r4 = r3
    2457:	r4 ^= r2
    2458:	r5 = 0xffffffff ll
    2460:	if r4 > r5 goto +0xd <p_deref1+0xd8>
    2461:	r3 <<= 0x20
    2462:	r3 >>= 0x20
    2463:	r4 = r2
    2464:	r4 &= 0x1f
    2465:	r4 |= 0x20
    2466:	if r4 > r3 goto +0x7 <p_deref1+0xd8>
    2467:	r2 &= 0x7fffff
    2468:	r3 = 0x0 ll
    2470:	r3 += r2
    2471:	r2 = *(u64 *)(r3 + 0x10)
    2472:	*(u64 *)(r1 + 0x20) = r2
    2473:	w0 = 0x0
    2474:	exit
```

### D checks elided (one check per object): p_deref4 (31 bytecode lines)
```
    2475:	r2 = *(u64 *)(r1 + 0x10)
    2476:	r3 = r2
    2477:	r3 >>= 0x2
    2478:	r3 &= 0x1ffff8
    2479:	r4 = 0x0 ll
    2481:	r4 += r3
    2482:	w0 = -0xe
    2483:	r3 = *(u64 *)(r4 + 0x0)
    2484:	r4 = r3
    2485:	r4 ^= r2
    2486:	r5 = 0xffffffff ll
    2488:	if r4 > r5 goto +0x13 <p_deref4+0x108>
    2489:	r3 <<= 0x20
    2490:	r3 >>= 0x20
    2491:	r4 = r2
    2492:	r4 &= 0x1f
    2493:	r4 |= 0x20
    2494:	if r4 > r3 goto +0xd <p_deref4+0x108>
    2495:	r2 &= 0x7fffff
    2496:	r3 = 0x0 ll
    2498:	r3 += r2
    2499:	r2 = *(u64 *)(r3 + 0x10)
    2500:	r4 = *(u64 *)(r3 + 0x18)
    2501:	r4 += r2
    2502:	r2 = *(u64 *)(r3 + 0x0)
    2503:	r4 += r2
    2504:	r2 = *(u64 *)(r3 + 0x8)
    2505:	r4 += r2
    2506:	*(u64 *)(r1 + 0x20) = r4
    2507:	w0 = 0x0
    2508:	exit
```

### A arena + per-object checks: p_deref1 (27 bytecode lines)
```
    2898:	r2 = *(u64 *)(r1 + 0x10)
    2899:	r3 = 0x0 ll
    2901:	r3 = r2
    2902:	r3 >>= 0x2
    2903:	r3 &= 0x3ffff8
    2904:	r4 = 0x0 ll
    2906:	r4 += r3
    2907:	w0 = -0xe
    2908:	r3 = *(u64 *)(r4 + 0x0)
    2909:	r4 = r3
    2910:	r4 >>= 0x20
    2911:	r5 = r2
    2912:	r5 >>= 0x30
    2913:	if r4 != r5 goto +0xc <p_deref1+0xe0>
    2914:	r3 <<= 0x20
    2915:	r3 >>= 0x20
    2916:	r4 = r2
    2917:	r4 &= 0x1f
    2918:	r4 += 0x18
    2919:	if r4 > r3 goto +0x6 <p_deref1+0xe0>
    2920:	r2 <<= 0x20
    2921:	r2 >>= 0x20
    2922:	r2 = addr_space_cast(r2, 0x0, 0x1)
    2923:	r2 = *(u64 *)(r2 + 0x10)
    2924:	*(u64 *)(r1 + 0x20) = r2
    2925:	w0 = 0x0
    2926:	exit
```

### A arena + per-object checks: p_deref4 (60 bytecode lines)
```
    2927:	r5 = *(u64 *)(r1 + 0x10)
    2928:	r2 = 0x0 ll
    2930:	r3 = r5
    2931:	r3 >>= 0x2
    2932:	r3 &= 0x3ffff8
    2933:	r2 = 0x0 ll
    2935:	r2 += r3
    2936:	w0 = -0xe
    2937:	r6 = *(u64 *)(r2 + 0x0)
    2938:	r3 = r6
    2939:	r3 >>= 0x20
    2940:	r4 = r5
    2941:	r4 >>= 0x30
    2942:	if r3 != r4 goto +0x2d <p_deref4+0x1e8>
    2943:	r6 <<= 0x20
    2944:	r6 >>= 0x20
    2945:	r4 = r5
    2946:	r4 &= 0x1f
    2947:	r7 = r4
    2948:	r7 += 0x18
    2949:	if r7 > r6 goto +0x26 <p_deref4+0x1e8>
    2950:	r5 <<= 0x20
    2951:	r5 >>= 0x20
    2952:	r5 = addr_space_cast(r5, 0x0, 0x1)
    2953:	r6 = *(u64 *)(r5 + 0x10)
    2954:	r7 = *(u64 *)(r2 + 0x0)
    2955:	r8 = r7
    2956:	r8 >>= 0x20
    2957:	if r8 != r3 goto +0x1e <p_deref4+0x1e8>
    2958:	r8 = r4
    2959:	r8 |= 0x20
    2960:	r7 <<= 0x20
    2961:	r7 >>= 0x20
    2962:	if r8 > r7 goto +0x19 <p_deref4+0x1e8>
    2963:	r7 = *(u64 *)(r5 + 0x18)
    2964:	r8 = *(u64 *)(r2 + 0x0)
    2965:	r9 = r8
    2966:	r9 >>= 0x20
    2967:	if r9 != r3 goto +0x14 <p_deref4+0x1e8>
    2968:	r9 = r4
    2969:	r9 += 0x8
    2970:	r8 <<= 0x20
    2971:	r8 >>= 0x20
    2972:	if r9 > r8 goto +0xf <p_deref4+0x1e8>
    2973:	r8 = *(u64 *)(r5 + 0x0)
    2974:	r2 = *(u64 *)(r2 + 0x0)
    2975:	r9 = r2
    2976:	r9 >>= 0x20
    2977:	if r9 != r3 goto +0xa <p_deref4+0x1e8>
    2978:	r4 += 0x10
    2979:	r2 <<= 0x20
    2980:	r2 >>= 0x20
    2981:	if r4 > r2 goto +0x6 <p_deref4+0x1e8>
    2982:	r7 += r6
    2983:	r7 += r8
    2984:	r2 = *(u64 *)(r5 + 0x8)
    2985:	r7 += r2
    2986:	*(u64 *)(r1 + 0x20) = r7
    2987:	w0 = 0x0
    2988:	exit
```

### A arena + checks elided: p_deref1 (27 bytecode lines)
```
    2667:	r2 = *(u64 *)(r1 + 0x10)
    2668:	r3 = 0x0 ll
    2670:	r3 = r2
    2671:	r3 >>= 0x2
    2672:	r3 &= 0x3ffff8
    2673:	r4 = 0x0 ll
    2675:	r4 += r3
    2676:	w0 = -0xe
    2677:	r3 = *(u64 *)(r4 + 0x0)
    2678:	r4 = r3
    2679:	r4 >>= 0x20
    2680:	r5 = r2
    2681:	r5 >>= 0x30
    2682:	if r4 != r5 goto +0xc <p_deref1+0xe0>
    2683:	r3 <<= 0x20
    2684:	r3 >>= 0x20
    2685:	r4 = r2
    2686:	r4 &= 0x1f
    2687:	r4 |= 0x20
    2688:	if r4 > r3 goto +0x6 <p_deref1+0xe0>
    2689:	r2 <<= 0x20
    2690:	r2 >>= 0x20
    2691:	r2 = addr_space_cast(r2, 0x0, 0x1)
    2692:	r2 = *(u64 *)(r2 + 0x10)
    2693:	*(u64 *)(r1 + 0x20) = r2
    2694:	w0 = 0x0
    2695:	exit
```

### A arena + checks elided: p_deref4 (33 bytecode lines)
```
    2696:	r2 = *(u64 *)(r1 + 0x10)
    2697:	r3 = 0x0 ll
    2699:	r3 = r2
    2700:	r3 >>= 0x2
    2701:	r3 &= 0x3ffff8
    2702:	r4 = 0x0 ll
    2704:	r4 += r3
    2705:	w0 = -0xe
    2706:	r3 = *(u64 *)(r4 + 0x0)
    2707:	r4 = r3
    2708:	r4 >>= 0x20
    2709:	r5 = r2
    2710:	r5 >>= 0x30
    2711:	if r4 != r5 goto +0x12 <p_deref4+0x110>
    2712:	r3 <<= 0x20
    2713:	r3 >>= 0x20
    2714:	r4 = r2
    2715:	r4 &= 0x1f
    2716:	r4 |= 0x20
    2717:	if r4 > r3 goto +0xc <p_deref4+0x110>
    2718:	r2 <<= 0x20
    2719:	r2 >>= 0x20
    2720:	r2 = addr_space_cast(r2, 0x0, 0x1)
    2721:	r3 = *(u64 *)(r2 + 0x10)
    2722:	r4 = *(u64 *)(r2 + 0x18)
    2723:	r4 += r3
    2724:	r3 = *(u64 *)(r2 + 0x0)
    2725:	r4 += r3
    2726:	r2 = *(u64 *)(r2 + 0x8)
    2727:	r4 += r2
    2728:	*(u64 *)(r1 + 0x20) = r4
    2729:	w0 = 0x0
    2730:	exit
```

