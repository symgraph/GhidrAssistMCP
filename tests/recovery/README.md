# GhidrAssistMCP recovery tests

These are local Linux x86-64 ELF fixtures for a shared billing problem. Each pair comes from one compilation. The build checks that stripping leaves the output unchanged and that the invoice matches the expected total.

| Language | Simple case | Moderate case | Expected totals |
| --- | --- | --- | --- |
| C | Padded record, active flag, floor at zero | Three records, skipped inactive row and two function pointers selected by zone | 61, 69 |
| C++ | Abstract tariff and one concrete plan | Two adjacent Itanium vtables, tiered pricing and an invoice loop | 60, 94 |
| Go | Pointer to a record with a string | Slice, map lookup, interface calls to percentage and flat discounts | 61, 80 |
| Rust | C-compatible record layout with a borrowed string | Slice traversal and two trait-object implementations | 61, 80 |

## Running locally

Use GCC, G++, binutils, Go, Rust, Python 3.10+ and requests. Use the local Ghidra 12.2 project manager with no active project, Streamable HTTP, synchronous tools and import enabled. Only enable import on a trusted endpoint. The server needs access to the same paths. No second GUI is launched. Set MCP_URL to the configured endpoint. Use `/mcp` for classic HTTP or `/mcp-modern` for stateless HTTP on 3.4.0+. The runner selects the protocol from the path before issuing calls. For the separate headless save test, pass `--modern` to `headless.py` to exercise the stateless endpoint.

```bash
cd tests/recovery
out=$(mktemp -d)
bash build.sh "$out/bin"
python3 live.py "$MCP_URL" "$out" c cpp go rust
```

The runner creates four new projects and logs responses in `$out/live.jsonl`. Use a fresh output directory for each run. The runner only edits the test programs. If Ghidra reports dirty tool configurations, the default run stops with the project open. Passing `--save-tool-configurations` explicitly permits updating shared tool templates on close. The runner never discards changes. Inspect the log for read failures. Negative class lookups on stripped C++ files are expected. The C edit check uses Ghidra 12.2 variable names and can fail on different compiler versions.

Run the optional read-only integration check from the repository root with all four generated projects closed. The tests use the local Ghidra libraries to open programs read-only. They also exercise Streamable HTTP with a selected fixture.

```bash
GHIDRASSIST_RECOVERY_DIR="$out" GHIDRA_INSTALL_DIR="$HOME/tools/ghidra_12.2_PUBLIC" ./gradlew test
```

## Measurements and corrections

The December 26 run used Ghidra 12.2, GCC 16.2.1, Go 1.26.12 and rustc 1.97.1. The local server initially ran a November 18 build. The checkout at 9c8d825 already contained the November 23 project recovery fix. Both jars identify as 3.1.0.

The probes use `nm -C` on the symbolized twin to select the same function addresses in the stripped binary. The search results measure discovery separately. These controlled comparisons measure analysis at known addresses. Source names supplied in edit tests measure persistence. Optimizations can specialize a function and remove arguments.

* **Projects.** The old build returned “Unexpected - two or more projects active” after create, save-close and reopen. The checkout build passed the same sequence in the local GUI. It also restored four C programs and kept edits when switching Rust → C → Rust → C++. A busy command sometimes briefly blocked saving after analysis. The runner retries only busy saves and closes. A fresh C rerun stalled in AutoAnalysisManager.scheduleWorker after the previous program finished. The GUI path now starts an explicit background analysis command on the target program so its queue gets drained even when another program is still finishing work. Dirty CodeBrowser settings independently blocked an ordinary save-close. The opt-in close flag now uses the same checked template save as project switching. Ordinary closes still protect dirty settings and plugin data.
* **Names and signatures.** All 24 selected functions decompiled. The 12 symbolized targets had source names. The three stripped Go targets retained names through Go metadata. The nine other stripped targets had generated names. All 12 stripped database declarations reported zero parameters while their decompilations showed arguments. The tools now identify the signature source and warn on default signatures. Five of 24 parameter lists were out of index order. The list now follows the parameter index and uses the symbol type when a high variable is absent.
* **C.** Structure inference on the stripped moderate quote recovered a 16-byte record with offsets 0, 4, 6, 7 and 8 and widths 4, 2, 1, 1 and 8. Names and signedness still need review. Renaming the function, two parameters, one local and five fields produced readable pseudocode and persisted across reopen.
* **C++.** The old class report recognized the two table symbols but omitted all eight slots, called constructors methods and assigned unsupported access modifiers. The new reader reports structure fields and constructors, checks class identity and emits slot addresses and target names. On the moderate project the table bases were 0x4013b0 and 0x4013e0. Each has two header words followed by charge, label and two destructor entries. A read-only regression checks the two adjacent tables. Missing and ambiguous classes now return errors. The reader handles common 32/64-bit absolute pointers, scans at most 256 slots and stops at the first unresolved function. Stripped C++ had no billing class namespaces.
* **Indirect dispatch.** The old callee report for the C++ quote listed only printf. The new result also identifies indirect call instructions without claiming runtime targets. The stripped Go ledger retained map access and an indirect call but lost the named slice and interface types. Its four apparent parameters illustrate ABI expansion.
* **Rust.** Defined-string search missed the stripped format literal. Byte search found meter.rs at 0x201ffe, one byte after the referenced format data. In the moderate ledger, two data/vtable pairs at 0x202c60 led via slot +0x18 to 0x210b80 and 0x210ba0. Auto-analysis missed both functions. Creating them without clearing existing units and applying named prototypes recovered the percentage and flat adjustments. The latter decompiled to `return amount - *discount;`. These addresses describe this build only.

## Recovery checks in 3.2.0

The four read-only tools return structured results. The following limits matter when interpreting the evidence.

* **`inspect_dispatch_table`** handles 32-bit and 64-bit absolute pointers in the default address space. Select `itanium` for a C++ offset-to-top and RTTI header, `plain` for a callable address point, `go` for an itab or `rust` for a drop, size and alignment header. The default `auto` uses header and code-pointer heuristics. The scan stops at non-code data or `max_slots` (default 32, maximum 128). The C++ regression checks two separate four-entry tables. At a computed call the tool traces a high p-code load, including small masked constant arrays such as the two Rust trait tables. Runtime-only bases may yield just a displacement and a warning. Matching displacement does not prove a runtime target. Relative tables, multiple-inheritance adjustments and pointer authentication are outside this reader.
* **`preview_structure`** combines pointer-relative loads, stores and known members with one-hop direct argument transfers. The default `max_related` is four. Use zero for just the selected function. Scaled indexes indicate possible strides. Sign extension and comparison uses suggest signedness. Overlapping and conflicting fields remain visible and are excluded from the editable proposal. The C test covers 16-byte records and the link to a ledger callee. The 24-byte Go and Rust tests cover compound labels and unrolled caller accesses. Unknown aliases, indirect transfers and optimizer-elided fields can leave gaps.
* **`compare_function_signatures`** samples up to four direct call sites by default, capped at 16. High p-code arguments are estimates that may depend on the stored prototype. A constant observed in the same position at every sampled site, with at least two observations, is flagged for possible specialization. A split ABI location may carry one source value, as in the Go slice test. Rename previews reject stale keys and flag name collisions. Use `rename_local_variable` only after reviewing a preview.
* **`search_string_fragments`** searches literal UTF-8, UTF-16LE, UTF-16BE, US-ASCII or ISO-8859-1 bytes in loaded initialized memory. Results include overlapping matches, a containing data object when available, up to 32 references per match, and possible prefix or pointer-length metadata. Reference targets up to 32 bytes before the match and the enclosing object's start are considered. The Rust literal test checks a reference one byte before the match.
