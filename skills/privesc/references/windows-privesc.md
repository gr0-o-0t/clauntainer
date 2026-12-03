# Windows privesc — checks in hit-rate order

1. **`whoami /all`**: already in Administrators? `SeImpersonatePrivilege` or
   `SeCreateTokenPrivilege` (service context → printspoofer-class escalation).
2. **Unquoted service paths**: `wmic service get name,displayname,pathofimage` —
   a path with spaces and no quotes → drop your exe at the first word.
3. **Writable service binaries**: the service's exe or dir writable by you →
   replace it, restart the service.
4. **AlwaysInstallElevated**:
   `reg query HKLM\Software\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated`
   (and the WOW6432Node twin) — 1/1 → mshta an `.hta` to SYSTEM.
5. **Scheduled tasks**: task action path writable by you.
6. **Registry autoruns / startup dirs** you can write to (next boot / logon).
7. **Tokens**: `whoami /user` vs processes running as others (token theft).
8. **Pass-the-hash**: useful once you have an NT hash or SAM dump — usually
   circular (needs SYSTEM or admin first); note it, don't chase it first.
9. **AppLocker / WDAC bypass**:
   `reg query HKLM\Software\Policies\Microsoft\Windows\SrpV2` — if policies
   exist, `reg query HKLM\Software\Microsoft\PolicyManager` for a writable policy file.
10. **Kernel (last resort)**: `winver` + `systeminfo` for the exact build; check
    KEV (PrintNightmare, HiveHash-class) before writing anything custom.
