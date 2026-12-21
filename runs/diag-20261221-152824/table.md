| variant | run | entry gateway | exit gateway | outcome | build s | probes ok | held ok | fresh TLS <=15 s | fresh TLS <=60 s | first probe fail s | held reply msgs from s | timeline |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| compose | docker-dn-1 | 63MTXcLL | BW1Aia6q | ready | 9.1 | 3/12 | 3/12 | 2/12 | 2/12 | 40 | ? | `PHF PHF PHf phf phf phf phf phf phf phf phf phf` |
| compose | docker-dn-2 | 2Pi6G9ig | 58VhB3sm | ready | 9.7 | 1/12 | 2/12 | 0/12 | 0/12 | 20 | ? | `PHf pHf phf phf phf phf phf phf phf phf phf phf` |
| compose | docker-dn-3 | 9JbUTsV9 | Vo7pueW7 | not_ready (timeout at tls dns10.quad9.net) | 9.0 | - | - | - | - | - | ? | |
| compose | docker-dn-4 | BkwGWTHN | 6yeQeryR | not_ready (timeout at tls dns10.quad9.net) | 10.3 | - | - | - | - | - | ? | |
| compose | docker-nd-1 | 53KvnfRt | 53KvnfRt | ready | 10.4 | 6/12 | 6/12 | 5/12 | 5/12 | 70 | ? | `PHF PHF PHF PHF PHF PHf phf phf phf phf phf phf` |
| compose | docker-nd-2 | BkwGWTHN | 8M6az38s | not_ready (timeout at tcp dns10.quad9.net) | 22.1 | - | - | - | - | - | ? | |
| compose | docker-nd-3 | 41qyp56r | ZWqqqYrw | not_ready (timeout at tls dns10.quad9.net) | 9.9 | - | - | - | - | - | ? | |
| compose | docker-nd-4 | 9xtDjLxb | HQ6ppDFw | ready | 10.2 | 1/12 | 1/12 | 0/12 | 0/12 | 20 | ? | `PHf phf phf phf phf phf phf phf phf phf phf phf` |
| compose | native-dn-1 | FrC4uixa | 8h489z12 | ready | 10.7 | 0/12 | 0/12 | 0/12 | 0/12 | 10 | ? | `phf phf phf phf phf phf phf phf phf phf phf phf` |
| compose | native-dn-2 | ZWqqqYrw | 7Z6BJang | not_ready (timeout at tls cloudflare-dns.com) | 10.5 | - | - | - | - | - | ? | |
| compose | native-dn-3 | 7ZSAnzcZ | 9Lf7mj1i | ready | 11.0 | 0/12 | 0/12 | 0/12 | 0/12 | 10 | ? | `phf phf phf phf phf phf phf phf phf phf phf phf` |
| compose | native-nd-1 | DK46aDSs | AFtoVgdN | ready | 10.7 | 12/12 | 12/12 | 12/12 | 12/12 | - | ? | `PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF` |
| compose | native-nd-2 | FrJcXWoS | 9k2eQcYd | not_ready (timeout at tls dns10.quad9.net) | 10.0 | - | - | - | - | - | ? | |
| compose | native-nd-3 | 77aRs7y3 | EG3ZYhYs | not_ready (timeout at tcp dns10.quad9.net) | 12.3 | - | - | - | - | - | ? | |
| compose | native-nd-4 | 3KkA3x8j | CpwzfqW5 | not_ready (timeout at tcp dns10.quad9.net) | 9.6 | - | - | - | - | - | ? | |
| compose | native-nd-5 | 3vK8umDk | 9AHi1Pfu | ready | 10.9 | 0/12 | 0/12 | 0/12 | 0/12 | 10 | ? | `phf phf phf phf phf phf phf phf phf phf phf phf` |
| debug | d1 | 7qfL9eDP | 4X2LMqg9 | not_ready (timeout at tls dns10.quad9.net) | 10.3 | - | - | - | - | - | ? | |
| debug | d2 | 2fmT78dC | GND5vnWK | ready | 9.6 | 1/12 | 0/12 | 0/12 | 0/12 | 20 | ? | `Phf phf phf phf phf phf phf phf phf phf phf phf` |
| solo-gaplog | native-1 | 2djmrzZ6 | HNgJL8B9 | not_ready (timeout at tcp dns10.quad9.net) | 13.3 | - | - | - | - | - | 0 msgs, 0 pkts in 20 s | |
| solo-gaplog | native-2 | BkwGWTHN | XWnifCnz | not_ready (timeout at tls dns10.quad9.net) | 9.9 | - | - | - | - | - | held (8 msgs, 0 pkts in 20 s) | |
| solo-gaplog | native-3 | 4WpUENBh | 3eYFHcqn | not_ready (timeout at tls cloudflare-dns.com) | 10.9 | - | - | - | - | - | 3 msgs, 9 pkts in 20 s | |
| solo-gaplog | native-4 | ES962rrd | 8jwku7Xz | not_ready (timeout at tls dns10.quad9.net) | 10.2 | - | - | - | - | - | held (7 msgs, 0 pkts in 20 s) | |
| solo-gaplog | native-5 | 2uBgsNQB | 2BAafQPr | ready | 10.6 | 0/12 | 0/12 | 0/12 | 0/12 | 10 | 10 | `phf phf phf phf phf phf phf phf phf phf phf phf` |
| solo-gapskip | native-1 | GueqWF5v | BSgn2wR3 | ready | 10.4 | 12/12 | 12/12 | 11/12 | 11/12 | - | - | `PHF PHF PHF PHF PHF PHF PHf PHF PHF PHF PHF PHF` |
| solo-gapskip | native-2 | 6yeQeryR | 489z6uda | ready | 10.4 | 9/12 | 12/12 | 12/12 | 12/12 | 10 | - | `pHF pHF PHF PHF PHF PHF pHF PHF PHF PHF PHF PHF` |
| solo-gapskip | native-3 | Ence58nD | 7WwYYRyH | not_ready (timeout at dns dns10.quad9.net) | 9.3 | - | - | - | - | - | 2 msgs, 3 pkts in 20 s | |
| solo-gapskip | native-4 | 5k434Ehs | 5aWBDvVJ | not_ready (timeout at tcp dns10.quad9.net) | 11.6 | - | - | - | - | - | 0 msgs, 0 pkts in 20 s | |
| solo-gapskip | native-5 | 2BAafQPr | 8kBPNofs | ready | 10.2 | 8/12 | 12/12 | 10/12 | 10/12 | 70 | - | `PHF PHF PHF PHF PHF PHF pHF pHF pHf pHf PHF PHF` |
| after-native | native-n-1 | HiVGQq2r | 8g616KUz | ready | 11.7 | 12/12 | 0/12 | 10/12 | 10/12 | - | - | `PhF PhF PhF PhF PhF Phf PhF PhF PhF PhF Phf PhF` |
| after-native | native-n-2 | EXaGhVN2 | 3H2NaUfC | ready | 11.2 | 12/12 | 12/12 | 11/12 | 11/12 | - | - | `PHF PHF PHF PHF PHF PHF PHF PHF PHf PHF PHF PHF` |
| after-native | native-n-3 | CsLuRvmh | HbujRW8x | ready | 8.3 | 12/12 | 12/12 | 10/12 | 10/12 | - | - | `PHF PHF PHF PHf PHF PHF PHF PHF PHF PHF PHf PHF` |
| after-native | native-n-4 | ? | - | build_failed (Nym SDK error: the current network topology seem to be insufficient to route any packets through:
	one (or more) of mixing layers does not have any valid nodes available) | 8.6 | - | - | - | - | - | ? | |
| after-native | native-n-5 | 7QxGjb9a | 8gVEpkz8 | ready | 9.8 | 12/12 | 12/12 | 12/12 | 12/12 | - | - | `PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF` |
| after-docker | docker-d-1 | GQvHcg61 | LPCY6R1D | ready | 11.9 | 12/12 | 12/12 | 12/12 | 12/12 | - | - | `PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF` |
| after-docker | docker-d-2 | 6359hWch | 5efbg5vi | not_ready (timeout at tcp dns10.quad9.net) | 9.9 | - | - | - | - | - | 0 msgs, 0 pkts in 20 s | |
| after-docker | docker-d-3 | 9mtq2LUC | HcF63hBw | ready | 13.8 | 5/12 | 6/12 | 4/12 | 4/12 | 50 | - | `PHF PHF PHF PHf phf phf phf phf phf phf pHf PHF` |
| after-docker | docker-d-4 | 66hJG7yL | BaMt7n6v | ready | 9.4 | 12/12 | 12/12 | 12/12 | 12/12 | - | - | `PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF` |
| after-docker | docker-d-5 | 3igehgtp | 3bku4KDp | ready | 9.4 | 12/12 | 12/12 | 11/12 | 11/12 | - | - | `PHf PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF PHF` |

| variant | kind | tunnels | ready | ready and no probe failure in 120 s | probes ok | held ok | fresh TLS <=15 s | fresh TLS <=60 s |
|---|---|---|---|---|---|---|---|---|
| after-docker | docker | 5 | 4 | 3 | 41/48 (85%) | 42/48 (88%) | 39/48 (81%) | 39/48 (81%) |
| after-native | native | 5 | 4 | 4 | 48/48 (100%) | 36/48 (75%) | 43/48 (90%) | 43/48 (90%) |
| compose | docker | 8 | 4 | 0 | 11/48 (23%) | 12/48 (25%) | 7/48 (15%) | 7/48 (15%) |
| compose | native | 8 | 4 | 1 | 12/48 (25%) | 12/48 (25%) | 12/48 (25%) | 12/48 (25%) |
| debug | d1 | 1 | 0 | 0 | 0/0 (0%) | 0/0 (0%) | 0/0 (0%) | 0/0 (0%) |
| debug | d2 | 1 | 1 | 0 | 1/12 (8%) | 0/12 (0%) | 0/12 (0%) | 0/12 (0%) |
| solo-gaplog | native | 5 | 1 | 0 | 0/12 (0%) | 0/12 (0%) | 0/12 (0%) | 0/12 (0%) |
| solo-gapskip | native | 5 | 3 | 1 | 29/36 (81%) | 36/36 (100%) | 33/36 (92%) | 33/36 (92%) |

Fresh connections that completed (ms from the dial):

| variant | kind | stage | n | min | p25 | p50 | p75 | p90 | max | > 15 s |
|---|---|---|---|---|---|---|---|---|---|---|
| after-docker | docker | tcp connect | 48 | 668 | 901 | 1010 | 1815 | 13785 | 59330 | 5 |
| after-native | native | tcp connect | 48 | 648 | 1018 | 1221 | 2020 | 3906 | 8216 | 0 |
| compose | docker | tcp connect | 11 | 984 | 1032 | 1119 | 1423 | 2056 | 5457 | 0 |
| compose | native | tcp connect | 12 | 720 | 1011 | 1223 | 1455 | 1746 | 1786 | 0 |
| solo-gapskip | native | tcp connect | 36 | 601 | 915 | 1082 | 2066 | 3692 | 7272 | 0 |
| after-docker | docker | tcp + tls | 39 | 3362 | 3783 | 4622 | 5552 | 7412 | 10294 | 0 |
| after-native | native | tcp + tls | 43 | 3561 | 4859 | 7017 | 9084 | 13004 | 13755 | 0 |
| compose | docker | tcp + tls | 7 | 3917 | 5084 | 6063 | 6169 | 6834 | 7219 | 0 |
| compose | native | tcp + tls | 12 | 3491 | 3997 | 4769 | 6202 | 6908 | 7177 | 0 |
| solo-gapskip | native | tcp + tls | 33 | 3693 | 6278 | 8909 | 11183 | 13327 | 14646 | 0 |
