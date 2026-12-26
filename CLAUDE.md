# GhidrAssistMCP workspace guide

GhidrAssistMCP is a Ghidra extension exposing static analysis, annotation, project operations, and program data through MCP. Work through the workspace symlink and preserve unrelated user changes. Never add a Co-Authored-By commit line.

## Build and validation

Use Java 25 or newer and the Gradle version supported by the selected Ghidra installation. The wrapper pins a supported Gradle release. Local compatibility builds use Ghidra 12.0, 12.1, and 12.2.

```bash
GHIDRA_INSTALL_DIR=/home/jtang613/tools/ghidra_12.0_PUBLIC /opt/gradle/bin/gradle buildExtension test
```

The product release version is `3.4.0`, declared in `build.gradle` and the backend server metadata. Keep them synchronized when bumping releases. ZIPs and jar manifests carry that version. `extension.properties.version` must retain the Ghidra compatibility token.

The extension ZIP is written to `dist/`. `installExtension` changes the Ghidra installation and user extension directories; building alone does not install it. Tests are under `src/test/java/` and use JUnit Jupiter. Include HTTP protocol tests when transport behavior changes, catalog contracts for names/schemas, and focused lifetime tests for concurrency changes.

## Architecture

- `GhidrAssistMCPInitializer`: GUI module bootstrap, skipped in headless Ghidra.
- `GhidrAssistMCPApplicationPlugin`: project-manager application owner and CodeBrowser discovery.
- `GhidrAssistMCPPlugin`: lightweight CodeBrowser adapter, with per-window cursor/focus context.
- `GhidrAssistMCPManager`: one shared runtime, backend, server, configuration, and bounded log. The project manager keeps it alive after all browsers close.
- `GhidrAssistMCPProvider`: a per-window view of shared state. Providers never own the transport or independently load settings into the backend.
- `GhidrAssistMCPBackend`: catalog, validation, program resolution, result/error handling, caching, resources, prompts, and jobs.
- `GhidrAssistMCPServer`: hosts `ModernEndpoint` at `/mcp-modern`, classic Streamable HTTP at `/mcp` and legacy SSE at `/sse` and `/message` on one Jetty server.
- `tools/RationalizedToolCatalog` and `tools/ExplicitTool`: operation-specific public contracts over shared implementations. The public catalog has 109 tools, 102 enabled by default. Waiting headless sessions also register `finish_session`.
- `ReadBudget` applies response limits to live, cached and polled reads. `tools/MutationPolicy` carries symbol provenance and overwrite consent across worker and event threads.
- `project/`: GUI project creation, opening, saving, and closing in the application-owned frontend.
- `ProjectOperationGate`: fail-fast lifecycle exclusion across tools, resources, prompts, and physical async-worker cleanup.
- `tasks/`: custom job tracking, bounded pending work, cancellation, and execution cleanup.
- `cache/`: program identity/revision-aware raw result caching.
- `decompiler/`: isolated per-call decompiler sessions, using the owning CodeBrowser's options.

Use public Ghidra APIs. Keep Swing/ProgramManager operations on the event thread and expensive program loading, decompilation, and server lifecycle work off it. Retain program consumers across asynchronous work and release them on completion, cancellation before execution, failed submission, and shutdown.

## MCP contracts

The stock Close Project action delivers the frontend's project-closed callbacks. Explicit discard must also deliver them while preserving the last saved session. Ghidra 12.x exposes listener registration publicly and keeps the listener collection package-private. The discard path checks access to that collection before closing anything. Exercise both close paths and reopen a project when changing supported Ghidra versions. For native Reopen, the project-manager event precedes Ghidra’s recovery notification. On Ghidra 12.x, `ProjectRecovery` checks the snapshot plugin’s tracked project and sends the missing close callback only for a confirmed closed project. It uses Ghidra’s public callbacks to transfer the timer and file listeners. Set `GHIDRASSIST_TEST_DISPLAY` to a test X display to include the real Reopen regression in `gradlew test`.

Use descriptive `verb_noun` names. Reads and mutations should be separate public tools; keep discriminators inside shared implementations. `get_disassembly` reads instructions, while `disassemble_bytes` changes the listing. `get_function_hash` computes SHA-256; `get_function_byte_pattern` returns a masked prefix; `get_function_prototype` reads the C declaration.

Validate inputs and return `isError=true` for operation failures. Preserve all content kinds, structured content, metadata, and error flags when adding context. Output schemas must cover every successful result shape, including an initial custom async-job handle where applicable. Prefer typed results for new tools and preserve text compatibility.

Program-specific tools accept `program_name`, preferably an exact project path. Unknown/ambiguous explicit targets must never fall back to an active program. Cursor tools use the focused browser. Project/job tools declare that they do not require a program. `import_file.program_name` is the new imported program's name, not a target selector.

`create_project`, `open_project`, `save_project`, and `close_project` are synchronous lifecycle operations with structured results. They do not require a program or accept `program_name`. Declare `isProjectLifecycleOperation()` so the backend serializes transitions against other MCP work. Open switches away from an active project only with `save_current=true`. Save the bound source project and its changed tools before closing, and restore its saved session if opening the destination fails and the manager is idle. Create requires an idle project manager. Open uses an exact absolute `.gpr` path with `restore_state=false` by default. Close defaults to refusing unsaved changes; `save` and `discard_changes` are explicit, mutually exclusive choices. Keep the frontend/runtime alive when a project closes. Saving project session metadata alone does not save dirty program files: use the controller's checked file-save path. Recheck the active project and open-data membership immediately before closing on the event thread. Automatic view attachment must preserve the existing configuration-dirty flag. Use `save=true` with `save_tool_configurations=true` to persist changed tool templates on close. Unsaved plugin data or conflicting template changes can still block closure. Running commands and busy domain-object locks always prevent saving/closing. The metadata-save receipt uses a private project SaveState checkpoint and verifies the persisted project-state file because Ghidra's void save API swallows I/O failures; use the JDK XML parser and keep this verification tested against supported host versions. Normal closure also honors the stock action's plugin vetoes. Include installed plugins in GUI acceptance.

`import_file`, `export_program`, and script operations remain disabled by default. Legacy settings migrate to canonical operations. Old backend aliases support internal compatibility only; they are not exposed as HTTP tools. Clients must refresh their catalog after upgrade.

MCP Java SDK 2.2.1 supplies both protocol generations through `mcp-core` and `mcp-json-jackson2`. Keep modern SDK types in the adapter. Modern HTTP uses `2026-07-28` metadata per request. Classic HTTP negotiates up to `2025-11-25` and legacy SSE uses `2024-11-05`. Preserve both initialization-based transports in 3.x. Retirement is a tier-1 goal for 4.0.0. The application job tools do not implement negotiated MCP Tasks.

Gradle generates `ManagedStreamableTransport` from the pinned SDK sources to fix the leaked session timer in SDK issue #1342. On SDK upgrade, revisit the backport and verify idle expiry, active sessions, restart and packaged JVM exit. Keep release version assertions synchronized in the HTTP tests and packaged smoke test.

Generated `lib/` may contain stale jars from prior builds. The Gradle configuration excludes those jars from compilation and packaging. Shadow bundles the selected SDK, Jackson, NetworkNT, Jetty, Servlet, Reactor, and SLF4J runtime under private `ghidrassistmcp.internal.*` packages in one jar; Ghidra API and host Gson remain external. A subprocess test loads the packaged jar after Ghidra's libraries to check isolation and HTTP behavior.

## Documentation

`README.md` describes installation, startup, endpoints, and usage. `docs/modernization-review.md` contains the complete previous-to-current tool mapping, architecture decisions, compatibility notes, proposed additions, and validation matrix. Keep them consistent with the live catalog. There are no analyzer/loader/exporter skeleton components in this extension.
