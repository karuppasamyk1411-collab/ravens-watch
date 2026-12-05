# Export vs tests.csv vs documented matrix

| | exported | documented | match |
|---|---|---|---|
| TP | 27 | 27 | YES |
| FN | 5 | 5 | YES |
| FP | 9 | 9 | YES |
| TN | 1 | 1 | YES |

## Per-row detail

| id | label | technique | expected | fired | n | verdict |
|---|---|---|---|---|---|---|
| 1 | malicious | Kerberos user enumeration | 100340 | 100340 x8 | 8 | TP |
| 2 | malicious | RID cycling SAMR | 100374 | 100374 x6 | 6 | TP |
| 3 | malicious | Password spray | 100374 | 100374 x6 | 6 | TP |
| 4 | malicious | User creation | 100144 | 100144 x2 | 2 | TP |
| 5 | malicious | Added to Domain Admins | 100140 | 100140 x1 | 1 | TP |
| 6 | malicious | Password reset | 100121 | 100121 x3 | 3 | TP |
| 8 | malicious | Service install | 100195 | 100195 x1 | 1 | TP |
| 9 | malicious | Scheduled task persistence | 100192 | 100192 x1 | 1 | TP |
| 10 | malicious | DCSync DRSUAPI | 100102 | 100102 x57 | 57 | TP |
| 11 | malicious | AS-REP roast | 100103 | 100103 x1 | 1 | TP |
| 12 | malicious | Kerberoast SPN | 100101 | - | 0 | FN |
| 13 | malicious | Security log cleared | none | - | 0 | FN |
| 14 | malicious | Defender disabled | 100316 | 100316 x5 | 5 | TP |
| 15 | malicious | Audit policy tampered | 100143 | 100143 x2 | 2 | TP |
| 16 | malicious | Encoded hidden PowerShell | 100187 | 100187 x3 | 3 | TP |
| 17 | malicious | Recon net user domain | none | - | 0 | FN |
| 19 | malicious | Machine account created | 100264 | 100264 x1 | 1 | TP |
| 20 | malicious | userAccountControl modified | 100172 | 100172 x5 | 5 | TP |
| 21 | malicious | Privileged group via dir write | 100170 | 100170 x1 | 1 | TP |
| 22 | malicious | GPO modification | 100170 | 100170 x1 | 1 | TP |
| 23 | malicious | Roastable user create change | 100122;100144 | 100122 x10;100144 x4 | 14 | TP |
| 24 | malicious | LDAP search flood | 100354 | 100354 x35 | 35 | TP |
| 25 | malicious | LSASS memory access | 100197 | 100197 x21 | 21 | TP |
| 26 | malicious | LLMNR NBT-NS bait | 100231 | 100231 x99 | 99 | TP |
| 27 | malicious | Timestomping | 100218 | 100218 x13 | 13 | TP |
| 28 | malicious | Teams updater masquerade | none | - | 0 | FN |
| 29 | malicious | Vendor masquerade LOLBAS | 100151 | 100151 x13 | 13 | TP |
| 31 | malicious | Reverse SSH tunnel | 100390 | - | 0 | FN |
| 32 | malicious | PowerShell download cradle | 100313 | 100313 x7 | 7 | TP |
| 33 | malicious | PowerShell credential tooling | 100314 | 100314 x3 | 3 | TP |
| 34 | benign | RDP/interactive logon as domain admin | 100184;100344;100360;100361 | 100184 x4;100344 x1;100360 x1;100361 x1 | 7 | FP |
| 36 | benign | gpupdate /force (100353 LDAP) | 100304 | 100304 x2 | 2 | FP |
| 37 | benign | Get-ADUser -Filter * | Select -First 50 | 100354 | 100354 x4 | 4 | FP |
| 38 | benign | Defender quick scan (100197) | 100197 | 100197 x16 | 16 | FP |
| 39 | benign | Restart-Service WazuhSvc (100218) | 100218 | 100218 x8 | 8 | FP |
| 40 | benign | user changes own password | 100121 | - | 0 | TN |
| 42 | benign | create + delete harmless scheduled task  | 100192 | 100192 x1 | 1 | FP |
| 43 | benign | net use \\KINGSLANDING\SYSVOL | 100131 | 100131 x1 | 1 | FP |
| 44 | benign | rerun2 Start-Process -Credential admin ( | 100184 | 100184 x10 | 10 | FP |
| 45 | benign | rerun8 AD user create/add/remove/delete | 100144;100121;100122 | 100122 x4;100121 x2;100144 x2 | 8 | FP |
| 46 | malicious | ADCS CA private key export | 100560;100562 | 100560 x4;100562 x2 | 6 | TP |
| 48 | malicious | Golden/Silver ticket forged logon | 100394 | 100394 x1 | 1 | TP |
