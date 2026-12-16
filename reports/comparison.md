|  | Baseline | Hardened | Tailored | Change (baseline to hardened) |
|---|---:|---:|---:|---:|
| Score (out of 100) | 46.48 | 92.59 | 98.60 | +46.10 |
| CAT I fails | 10 | 3 | 0 | -7 |
| CAT II fails | 222 | 14 | 5 | -208 |
| CAT III fails | 20 | 6 | 1 | -14 |
| All fails | 255 | 23 | 6 | -232 |

Scan content: scap-security-guide 0.1.83, DISA STIG profile. Baseline scanned 2026-12-14, hardened scanned 2026-12-15. Fewer fails is better; "notchecked" rules are not counted as passes.

Tailored: the same hardened server, scanned 2026-12-16 against the STIG minus 17 documented exclusions (docs/exclusions-register.md). The gap between Hardened and Tailored comes from exclusions, not fixes.
