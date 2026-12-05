# Ultratreiber (UDX)

[![CI](https://github.com/marcohost33-maker/ultratreiber/actions/workflows/ci.yml/badge.svg)](https://github.com/marcohost33-maker/ultratreiber/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Status: research demonstrator](https://img.shields.io/badge/status-research%20demonstrator-orange.svg)

Ultratreiber (UDX, *Universal Driver & eXchange*) is a research demonstrator of an isolated, read-only access broker: a fail-closed request parser, OS-credential-bound peer identity and evidence-gated Linux (AF_UNIX) and Windows (named pipe) transport lanes, with no dependency on any client or model runtime.

> **Status: RESEARCH DEMONSTRATOR — NOT PRODUCTION READY.** Current wave: W32 (version 0.32.0). No release, no security approval.
>
> **Evidenced (local, not independently attested):**
> - Portable + Linux test suite, run without root (`python -m unittest discover -s tests`); per-wave logs in `evidence/*_NONROOT_TESTS.log`.
> - Native Windows 11 lane: the 47 pinned named-pipe tests of `tests/test_w12_windows_pipe.py` (23 runtime + 24 fault-injection) passed 47/47 on 2026-10-14 (Windows 11 Home 10.0.26200, Python 3.14.4, one standard account, not elevated): [`evidence/W16_NATIVE_WINDOWS_REPORT_FINAL.json`](evidence/W16_NATIVE_WINDOWS_REPORT_FINAL.json), summary in [`evidence/W16_WINDOWS_LANE_SUMMARY.json`](evidence/W16_WINDOWS_LANE_SUMMARY.json). The collector verdict `UNTRUSTED_REPORT_SCHEMA_VALID` is a syntax and local-hash check, not an attestation. Re-run on the same host at the public-prep commit `4b87f3b` (first run at a committed head; Python 3.14.4): 47/47, [`evidence/PUBLIC_PREP_NATIVE_WINDOWS_REPORT.json`](evidence/PUBLIC_PREP_NATIVE_WINDOWS_REPORT.json).
>
> - W17 (issue #2): the pipe owner is now set explicitly to the server user (`O:<SID>` in the SDDL). Before, an elevated administrator's pipe was owned by `BUILTIN\Administrators`, so the client's owner check refused it; Git Bash hid this because MSYS2/Cygwin rewrites the token's default owner. An OWNER RIGHTS ACE (`OW`) removes the owner's implicit `WRITE_DAC` (W14 finding UDX14-01). CI now runs the Windows suite under bash and pwsh, and the hosted-runner collector job is required (Windows Server, elevated Administrator — not standard-user evidence). The local Windows 11 reports above were taken on the pre-W17 source bytes; a fresh local collector run on W17 is pending. Details: [`docs/W17_PIPE_OWNER.md`](docs/W17_PIPE_OWNER.md).
>
> - W18: no ACE of the pipe grants `FILE_CREATE_PIPE_INSTANCE` any more. GRGW (`0x12019f`) contains `FILE_APPEND_DATA`, which for named pipes is the instance-creation bit. Every ACE now grants `FILE_GENERIC_READ | FILE_WRITE_DATA` (`0x12008b`), and clients open with exactly that mask, so a `GENERIC_WRITE` open is refused. Discriminating Windows tests run against the W17 descriptor as a control (second instance and legacy open are admitted there, refused under W18). The C++ candidates are compiled for the first time (MSVC `cl /W4 /WX`, CI job `cpp-candidate`) and cross-run against the Python lane in both directions. Details: [`docs/W18_LEAST_PRIVILEGE_PIPE_ACL.md`](docs/W18_LEAST_PRIVILEGE_PIPE_ACL.md).
>
> - W19: same user SID at the same integrity level is one trust domain ([`docs/ADR-UDX-006.md`](docs/ADR-UDX-006.md)); a pre-existing pipe name is reported as `PIPE_NAME_OCCUPIED` (CLI exit 21). Local Windows 11 run on the W18 bytes, Medium IL, UAC-filtered administrator token: 47/47 ([`docs/W18_LOCAL_WIN11_RUN.md`](docs/W18_LOCAL_WIN11_RUN.md)).
>
> - W20: **standard-account and second-account lane** in CI (`windows-account-matrix`). Two throwaway local accounts with no Administrators membership run as scheduled tasks. The second account and the elevated administrator are refused at open (`ERROR_ACCESS_DENIED`). The same-account control completes `PEER_OK` and the server identifies account A. The 47 pinned native tests pass as account A (47/47, `--verify` OK). The C++ probe now exits 21 for an occupied name, like the Python CLI. Details: [`docs/W20_STANDARD_ACCOUNT_LANE.md`](docs/W20_STANDARD_ACCOUNT_LANE.md).
>
> - W24: **bounded C++ pipe I/O** (UDX14-04 / UDX-W21-01 / UDX22-01; integrates the external reviews W21–W23). Server and client run every pipe operation overlapped under one absolute deadline (`windows/udx_bounded_pipe_io.hpp`: `GetOverlappedResultEx`, `CancelIoEx`, bounded settle, exit 31 if a cancelled I/O does not settle); `FlushFileBuffers` is replaced by a bounded wait for peer close. New exit codes 22 (deadline), 23 (`PEER_OK` written, peer did not close), 24 (bad arguments). The MSVC job runs six new negative-first native cases (connect / read / drain stall, silent server against the C++ client, bad arguments, small-budget positive control); a stall passes only with the typed exit code well before the stalling party lets go. Stale status claims in `SECURITY.md` fixed; W4/W5 gate files marked as historical snapshots; ADR-UDX-006 links the open G2-App gate. Details: [`docs/W24_BOUNDED_CPP_IO.md`](docs/W24_BOUNDED_CPP_IO.md).
>
> - W25: **real Low-IL, AppContainer and restricted-token principals** as separate processes (CI job `windows-principal-matrix`). The compiled C++ client is started suspended under each token; its token facts are read before it runs. Against the production security descriptor, Low IL and AppContainer are refused at open with `ERROR_ACCESS_DENIED` by both the Python and the C++ server, and the server sees no client. A restricted token passes the DACL and is refused by the server's token check (`RESTRICTED_TOKEN` / C++ exit 20). With a harness-only weakened descriptor, the server itself refuses the real Low-IL and AppContainer tokens (`INTEGRITY_TOO_LOW`; an AppContainer token is always Low IL, so `APPCONTAINER_CLIENT` is defense in depth). W25.1 (self-review) adds a handle allow-list for every child, typed C++ denial facts, a factorial attribution of the refusals and the same matrix under a throwaway **standard-account parent**: 16/16 in both modes. It also falsified one of our own hypotheses: a Medium label does not stop an AppContainer once the DACL grants `AC`, so for AppContainer clients the DACL is the only OS barrier. W25.2 (security fix): a Low-IL process of the same user can create the global pipe name and owns it with the user's SID, so an owner check alone accepted it. Both clients now also require an explicit mandatory label >= Medium before writing (C++ exit 7, Python `PIPE_LABEL_TOO_LOW`). A real Low-IL squatter received 0 bytes, and its attempt to set a Medium label failed with 1314. Details: [`docs/W25_PRINCIPAL_MATRIX.md`](docs/W25_PRINCIPAL_MATRIX.md).
>
> - W26: **cross-level policy (UT-A7-01/-03).** [`docs/ADR-UDX-007.md`](docs/ADR-UDX-007.md) (proposed) writes down the role model: one endpoint per (user SID, integrity level); Medium <-> High of the same user and AppContainer/LPAC clients are refused on purpose. It shows that the asymmetric rule proposed in review (`pipe_label >= client_il`) decides identically to the current equality rule on every input the kernel lets through. The principal matrix gains a `medium_il` principal (elevated parent only): a Medium client against the High pipe (`py_medium_il`, `cpp_medium_il`: refused at open with error 5 by the token's NO_WRITE_UP policy) and a Medium squatter that uses this project's own Medium descriptor (`squat_medium_il_production`: both elevated clients refuse it by the label-equality rule, C++ label line `rid=8192 own=12288`, 0 bytes to the squatter). Measured in CI run 43767612816. The UT6-02 prediction for the AppContainer cases under the elevated parent is now recorded as measured (CI run 42939565127). W26.1 (self-review): `tools/dk_runner.py` runs the discriminating-mutation specs reproducibly in CI (private work copy, no bytecode cache, byte-exact restore, skip and timeout never count as kills). Replaying all specs at this head found 14 stale anchors in the W12–W24 specs; their still-relevant mutations are re-anchored (`w26_carryover_*`). The matrix now reads the token premises (mandatory policy NO_WRITE_UP, UIAccess, virtualization) instead of assuming them, and a misleading owner field in the CI log is fixed. CI run 43772594391: 99/99 mutations killed on Linux, 162/162 on Windows (incl. 44 native, among them W25.2 14/14 after a two-sided test fix: the first reproducible native run found 12/14). Details: [`docs/W26_CROSS_IL_POLICY.md`](docs/W26_CROSS_IL_POLICY.md).
>
> - W27: **fd-handoff flake (UDX14-06) and two-sided guard sweep.** The cause of the Linux fd-handoff flake is measured and removed: the demo parent charged the start-up time of the child interpreter to the 2 s protocol timeout. Under CPU oversubscription the old demo failed in 12/15 and 15/15 runs, the new one in 0/15 ([`evidence/W27_FD_HANDOFF_LOAD.json`](evidence/W27_FD_HANDOFF_LOAD.json)). The demo now bounds start-up, protocol and teardown separately with typed exits; the protocol timeout is unchanged. A second defect surfaced on the way: the child inherited a non-blocking socket that Python reports as blocking. New tool `tools/guard_sweep.py` removes and forces every refusal (`if ... raise`) of the portable runtime in turn: all 163 refusals had a positive control, but 80 had no negative test. 67 are now tested, 13 are pinned with a reason (defense in depth or unreachable), and CI fails on any new one. No runtime defect was found; nothing under `udx_ref/` changed. Windows-only code is not part of the sweep. Details: [`docs/W27_STARTUP_AND_GUARD_SWEEP.md`](docs/W27_STARTUP_AND_GUARD_SWEEP.md).
>
> - W28: **guard sweep v2 and two runtime defects it led to.** Answers the cross-family review of W27 (A7-R6). UDX28-02: a clock returning an `int` beyond the float range made `PortalRequest`, `PreviewGate` and `DurableGrantStore` raise `OverflowError` instead of a typed refusal; for `now = 2**1024 - 2**970 - 1` the clock check passes but `now + 300` overflows, so the deadline refusal that W27 had pinned as unreachable is reachable. All three now refuse typed (deterministic property corpus, red on the W27 code). UDX28-01: a Clang build of CPython 3.13.18 lacks `fcntl.F_SEAL_*`; `sealed_snapshot` read them at import and five test modules failed to load. They are now resolved at use (`SEALING_UNAVAILABLE`). The sweep now also mutates refusals written as `if ... return <refusal>` and typed `except` handlers (mutant `UNTYPED`), and counts a kill only if a test method failed or raised (import/setup errors are `STRUCTURAL`). It found 11 untested refusals, two of them security-relevant test gaps in `PreviewGate` (a non-UUID request id, and a replayed id with a fresh grant, would have been accepted had the check been removed); all have negative tests now. Final local run: 197 refusals, 374 mutants, 363 killed (279 by assertion, 84 by an error inside a test, 0 structural), 11 pinned (W27: 13), EQUIVALENT pins with witness tests. W28.1 (self-review, answers the two Codex findings on #8 that W28 had missed): the sweep mutants no longer replace a condition but force its result (`((cond) and False)`), so a condition with a side effect (`sock.send`) keeps it; three refusals that W28 counted as killed only because the mutant also removed a send or a parse are now tested (two `REPLY_FAILED`, non-canonical response ids). Every kill is confirmed by re-running its failing tests (`UNRELIABLE` otherwise). UDX28-03: `DurableGrantStore` principals must be exact `uid_t` values (`2**63` raised `OverflowError`; `claim` matched `1000.0` and `True`). Final local run: 198 refusals, 376 mutants, 365 killed and all confirmed, 11 pinned. Details: [`docs/W28_SWEEP_V2_AND_CLOCK_RANGE.md`](docs/W28_SWEEP_V2_AND_CLOCK_RANGE.md).
>
> - W30: **C++ cancel path on a real kernel.** Test-only fault-injection builds (`#if UDX_FI_*` in `windows/udx_bounded_pipe_io.hpp`; the production token stream is pinned equal to W24) drive the two branches W24 could not reach natively: exit 31 when a cancelled I/O does not settle (server and client), and an I/O that completes after the deadline but before the cancel, which must stay a timeout (server and client). Two seeded 100-run boundary race campaigns against the production binaries with a guard-band oracle (never 31, never a `PEER_OK` fragment, 0 iff delivered, both sides of the deadline exercised). 11/11 discriminating mutations. Details: [`docs/W30_CANCEL_RACE.md`](docs/W30_CANCEL_RACE.md).
>
> - W31: **versioned delivery ACK and durable receipts (Linux AF_UNIX lane).** Answers W23 P1 DELIVERY ("peer close is not processing") and the G4 finding "volatile deque/cache only". A new opt-in lane (`--receipt-journal`) adds one `udx-ack/1` frame per exchange: request id, SHA-256 of the exact response bytes and the verdict of the client's strict decoder (`ACCEPTED`/`REJECTED`), answered by a server receipt. A private SQLite journal (WAL, `synchronous=FULL`, read back) records `RESERVED` before dispatch (replay protection that survives a restart, refused before the adapter is reached), `RESPONDING` with the digest before the first response byte (no response without a committed receipt), then `DELIVERED` / `CLIENT_REJECTED` / `UNACKED` with a typed reason; open receipts become `UNCERTAIN` at the next start and are never re-sent. Measured with real `SIGKILL`s of a journal process and of the server, a replay across a server restart and a legacy client against the acked server. The udx/0.1 lane is unchanged. An ACK means "a same-UID process received these bytes and its decoder accepted them", not application processing; power loss, Windows and C++ are not covered. Details: [`docs/W31_DELIVERY_RECEIPTS.md`](docs/W31_DELIVERY_RECEIPTS.md).
>
> - W32: **power-loss crash states of the receipt journal.** The real acknowledged lane (`ReceiptJournal(exclusive_owner=True)` + `serve_connection_acked`) runs once under `strace`; `tools/w32_crash_states.py` rebuilds every on-disk state a power cut could leave after each system call (ALICE method, OSDI '14; strict POSIX persistence model as in LazyFS, VLDB '24: data durable only after `fsync` of the file, directory entries only after `fsync` of the directory; unsynced writes dropped, kept as ordered prefix, reordered subset or torn at a 512-byte sector) and checks each state against the frames already sent (response digest, receipt state, known id; integrity check, journal open, `recover()`). Production settings (`synchronous=FULL`): 204 calls, 585 distinct states, 599 state/promise pairs, **0 violations**. Controls: `NORMAL` 18 360 and `OFF` 46 853 violating state/strategy occurrences under power loss but 0 in 179 and 173 application-crash states (the SQLite documentation's prediction, measured); a model that ignores `fsync` (55 097) or directory `fsync` (6432) fails, so SQLite's directory sync is load-bearing. Fail-closed on any unsupported call. 18/18 discriminating mutations (three Codex P2 findings on #13 fixed); CI job `power-loss-crash-states`. Not covered: real hardware caches that ignore flushes, other file systems, effects outside the journal. Details: [`docs/W32_POWER_LOSS_CRASH_STATES.md`](docs/W32_POWER_LOSS_CRASH_STATES.md).
>
> **NOT evidenced:** a second account in a different interactive session (W20 covers a second account via batch logon on the hosted Windows Server runner); AppContainers with capabilities, LPAC principals, and an AppContainer or restricted-token principal as pipe squatter (W25 covers Low-IL / AppContainer / restricted clients with an elevated and a standard-account parent on the hosted Windows Server runner; Low-IL squatters since W25.2, a Medium squatter against an elevated client since W26); UIAccess and virtualized tokens; service-account sessions; elevated owner / AccessCheck matrix; a second (remote) host; the C++ cancel-race path (exit 31) under kernel fault injection, repeated race runs and handle/memory profiles (W24 shows the deadline and cancellation on the normal path only, elevated hosted runner); delivery acknowledgement on Windows / named pipes and for the C++ binaries (W31 covers the Linux AF_UNIX lane only), application-level processing behind an ACK, power-loss durability of the receipt journal on real hardware (W32 explores the states a strict POSIX file system allows; drives that ignore flushes are out of reach); exit-code parity of the Python CLI with the new C++ codes 22/23; a two-sided guard sweep of the Windows-only module `udx_ref/windows_pipe.py` and of the C++ sources (W28 covers `if ... raise`, `if ... return <refusal>` and typed `except` handlers in the portable modules on Linux); independent security review or attestation; authentic portal consent; Android/iOS.

## Quick start

Requires Python 3.13 or newer (CI: 3.13 and 3.14). The runtime (`udx_ref/`) uses the standard library only; the tests additionally use `jsonschema` (`requirements-test.txt`; without it the contract-conformance tests skip as "NOT green") and Node.js 22 or newer for the cross-runtime interop tests (they skip when `node` is absent).

Linux shell (run as a normal user, not root):

```sh
git clone https://github.com/marcohost33-maker/ultratreiber.git && cd ultratreiber
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements-test.txt
PYTHONPATH=. python -m unittest discover -s tests -v
sha256sum -c SHA256SUMS_W12
```

Windows (PowerShell, standard user):

```powershell
git clone https://github.com/marcohost33-maker/ultratreiber.git; cd ultratreiber
py -3 -m pip install -r requirements-test.txt
$env:PYTHONPATH = '.'
py -3 -m unittest discover -s tests -v
py -3 tools/w15_windows_evidence.py --collect --repo . --timeout 300 --output "$env:TEMP\udx_native.json"
py -3 tools/w15_windows_evidence.py --verify "$env:TEMP\udx_native.json" --repo .
```

`SHA256SUMS_W12` is the current manifest (all tracked files except the two manifests); `SHA256SUMS` is the historical W11 import manifest, kept unchanged as a record and intentionally no longer current. The collector needs a full clone (it checks that the audited W14 baseline `26309e9` is an ancestor of `HEAD`) and byte-exact sources (`.gitattributes` disables line-ending conversion). Exit code 0 with verdict `UNTRUSTED_REPORT_SCHEMA_VALID` means the 47 pinned tests passed on that machine — nothing more. On Windows use a base interpreter, not a virtual environment: a venv's `python.exe` is a redirector that starts the real interpreter as a child process, so `test_same_user_cross_process_peer_ok` sees a different client PID and fails (observed with Python 3.13.13). Wave-by-wave design notes, audits and gates are in [`docs/`](docs/) (start with `W12_WINDOWS_LANE.md`, `W16_FAIL_CLOSED_EVIDENCE_HARDENING.md`, `W17_PIPE_OWNER.md`, `W18_LEAST_PRIVILEGE_PIPE_ACL.md`, `ROADMAP.md`).

## Citation, license, provenance

- Cite via [`CITATION.cff`](CITATION.cff) (GitHub: "Cite this repository").
- Licensed under the [Apache License 2.0](LICENSE); see [`NOTICE`](NOTICE). Copyright 2026 Marco Hostettler / Coworker Research (Coworkerz).
- Developed with the DI (digital intelligence) Coworker system — Coworker Research. Names such as Digi, Nigin, Vero, CodeFactory or `007acc2` in `docs/` refer to private Coworker Research projects and workspaces that are not publicly accessible.
- Security reports: [`SECURITY.md`](SECURITY.md). Contributing: [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

---

## UDX Standalone W11 v0.11 — isolated read-only broker research (historical wave notes)

**Status: WORKING RESEARCH DEMONSTRATOR, NOT PRODUCTION READY.** The platform-independent UDX and Linux IPC path remain standalone. No Digi/Nigin dependency. No GUI portal authorization, unrestricted device access or Windows runtime proof.

## W11 source audit / corrections

- Corrected `PortalRequest` invalid/non-finite/regressing clock handling including exact-deadline rejection. A pre-patch NaN-clock case accepted a simulated result; now denied.
- Serialized transactions for one shared SQLite connection via a per-instance reentrant lock; 12 concurrent same-grant claims yield exactly one winner in negative test.
- W11 evidence: `docs/W11_INDEPENDENT_CROSS_WAVE_AUDIT.md`, `docs/W11_CODEFACTORY_TRANSFER.md`, `docs/W11_ROADMAP_GATES.md` and `tests/test_w11_audit_hardening.py`.
- **RESEARCH ONLY**: no real authenticated portal consent, same-UID app isolation, Windows run, or production release.

## W10 additions

- `udx_ref/durable_grants.py` — local trusted-host journal: SQLite WAL+FULL, single-use grants bound to resource FD and actor roles, TTL, revoke, quarantine on uncertain recovery. This is NOT a user-consent issuer or immutable audit ledger.
- `udx_ref/authorized_handoff.py` — private, durable-claim-before-send SCM_RIGHTS wrapper.
- `udx_ref/portal_request.py` — fail-closed FileChooser correlation state machine. **Simulated input only**; authenticated D-Bus provenance is NOT implemented.
- `tools/demo_w10_cross_uid.py` and `tools/demo_w10_crash_recovery.py` — controlled Linux POSIX kernel credential and process-crash demonstrations.
- `tests/test_w10_grants_portal.py` — expiry, replay, UID binding, resource replacement, database permissions, concurrent claim, cross-device not claimed, forged portal reply rejection and terminal states.

## Reproduce

Run without root (tests require Python 3.13; inherited Node interoperability tests require Node):

```sh
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python tools/demo_w10_crash_recovery.py
PYTHONPATH=. python tools/bench_w10_journal.py
```

In **disposable controlled Linux environment only**, the root-assisted test launcher spawns *two unprivileged users* and drops privileges before UDX operations:

```sh
PYTHONPATH=. python tools/demo_w10_cross_uid.py
```

This launcher is **not** a deployable privileged daemon. See `docs/W10_CRITICAL_AUDIT.md` and `docs/W10_PRIVACY_CODEFACTORY.md`.

## Release gates still blocked

Native FileChooser/Document Portal and authentic user consent; per-app production sandbox including same-UID threat; Windows compilation and runtime attack tests; robust startup/crash/power-loss durability review; independent benchmark and security audit.
