# Security Policy

## Scope & Defensive Posture

`aegis-omni` is a strictly defensive enterprise AI security orchestration console and proof-carrying compliance engine.

- All host kernel and ELF64 inspections are strictly read-only.
- Out-of-tree engine builds isolate artifacts into `~/.cache/aegis-omni/` without mutating source repositories.
- Native C11 cryptography (`libaegis_omni.so`) compiles with `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=3`, Full RELRO (`-Wl,-z,relro,-z,now`), PIE, and NX (`-Wl,-z,noexecstack`), verified under GCC and Clang AddressSanitizer + UndefinedBehaviorSanitizer.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories at `https://github.com/jdishongh3/aegis-omni/security/advisories/new`.
