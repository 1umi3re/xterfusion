---
name: binary-reverse-engineering
description: >-
  Binary triage and reverse engineering: static hardening review, dynamic tracing, crash
  triage, ROP/offset calculation, and reproducible proof-of-crash evidence.
license: Proprietary
compatibility: XterFusion >=0.1; tools binary_triage, checksec, radare2, gdb_batch_debug, ropgadget
allowed-tools:
  - binary_triage
  - checksec
  - radare2
  - gdb_batch_debug
  - ropgadget
  - ropper
  - objdump
  - readelf
  - strings
  - xxd
metadata:
  tags: [binary, reverse-engineering, pwn, exploitation]
  version: "1.0"
  category: binary
---

# Binary Reverse Engineering Playbook

Start with triage, then read the code, then run it. Exploit development is about controlled
proof: a crash with the registers you predicted, an offset you computed, and a reproducible
input hash. A local shell on a lab binary is acceptable; a shell on production is not.

## Scope and stop conditions
- Confirm architecture, OS, and whether the binary is production or lab. Fuzzing and crashing
  are only for binaries the engagement allows you to execute.
- Prefer static and debugger evidence over fuzzing. Any network-facing fuzzing needs explicit
  target and rate approval.
- Stop after the smallest impact proof: crash/backtrace for a bug class, or a controlled
  payload showing RIP control in a lab.

## 1. Triage
```bash
binary_triage(path="/authorized/challenge.bin")
checksec --file=challenge.bin
strings -n 6 challenge.bin | head -80
readelf -h -l -S challenge.bin
xxd challenge.bin | head -20
```
Record: arch/bits/endianness, PIE, NX, stack canary, RELRO, FORTIFY, stripped status,
linked libraries, and suspicious strings (paths, formats, `system`, `%s`).

## 2. Static analysis
```bash
radare2 -q -c 'aaa; afl; izz' challenge.bin
objdump -d -M intel challenge.bin | less
readelf -s challenge.bin | head -60
```
- Locate `main` (symbols, `entry0`, `r2` analysis), then trace input -> validation -> sink.
- Look for unsafe functions: `strcpy`, `sprintf`, `gets`, `read` with attacker length,
  `system`/`execve` pairs, format-string calls, and integer arithmetic before `malloc`.
- For stripped libraries, identify by imports and unique constants; check for known CVE
  patterns only after confirming the version.

## 3. Dynamic analysis
```bash
gdb_batch_debug(binary="/authorized/challenge.bin", args="AAAA", commands="run; bt; info registers")
sandbox_cmd: strace -f -o .temp/trace.txt ./challenge.bin < input.txt
```
- Set breakpoints at validation and sink; inspect stack, heap, and arguments.
- Compare intended behavior with a long input; note where the crash occurs and which register
  or stack slot controls flow.
- Use `%p`/cyclic patterns for offsets; record the exact offset.

## 4. Bug class and exploitability
- Stack overflow: offset to RIP/EIP via cyclic pattern, check canary and NX.
- Format string: `%x`/`%s` probes, mapped stack arguments, write primitives with `%n`.
- Heap: path to allocator metadata under the available libc; identify allocation sizes.
- Integer bugs: signedness, truncation, overflow in size calculations.
- ROP: `ROPgadget --binary challenge.bin --only 'pop|ret'`, build a chain only in a lab
  environment with ASLR known; document leak requirement if PIE/NX/ASLR enabled.

## 5. Proof and evidence
- Keep the PoC input file, its sha256, and the debugger transcript showing control of the
  instruction pointer (or the sanitizer report).
- Reproduce with a fixed seed/disabled ASLR where applicable; state environment assumptions.
- Report: binary hash, mitigations, bug class, offset/primitive, and impact path.
- Verifier re-runs the same command with the same input and observes the same crash.

## Pitfalls
- A controlled crash under gdb is not a remote exploit; do not overstate impact.
- Different libc versions move offsets; pin the libc hash or run in the target image.
- Optimized builds inline functions; verify the actual call site before claiming a sink.
- Anti-debug checks may change behavior; note them and test with and without the debugger.
