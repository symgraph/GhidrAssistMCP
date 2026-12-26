# GhidrAssistMCP

A powerful Ghidra extension that provides an MCP (Model Context Protocol) server, enabling AI assistants and other tools to interact with Ghidra's reverse engineering capabilities through a standardized API.

## Overview

Version **3.4.0** adds a stateless MCP endpoint at `/mcp-modern` using Java SDK 2.2.1. Existing clients can keep their current URLs. New integrations should use the [modern protocol](#mcp-protocol-support) when supported. Retiring the older endpoints is a priority for 4.0.0.

GhidrAssistMCP bridges the gap between AI-powered analysis tools and Ghidra's comprehensive reverse engineering platform. By implementing the Model Context Protocol, this extension allows external AI assistants, automated analysis tools, and custom scripts to seamlessly interact with Ghidra's analysis capabilities.

### Key Features

- **MCP Server Integration**: Full Model Context Protocol server implementation using official SDK
- **Dual protocol support** for modern stateless HTTP, classic Streamable HTTP and legacy SSE
- **109 Explicit Tools**: Discoverable operation names with precise input contracts and read/write annotations (102 enabled by default)
- **6 MCP Resource Templates**: Program-specific data resources for program info, functions, strings, imports, exports, and segments
- **7 MCP Prompts**: Pre-built analysis prompts for common reverse engineering tasks
- **Result Caching**: Intelligent caching system to improve performance for repeated queries
- **Batch Pseudocode Reads**: Decompile functions together, with explicit line pagination and response budgets
- **Async Task Support**: Long-running operations execute asynchronously with task management
- **Multi-Program Support**: Work with multiple open programs simultaneously using `program_name`; use `list_open_programs` project paths to disambiguate duplicate filenames
- **Application Startup**: MCP is available as soon as the project manager opens, before CodeBrowser
- **Shared Views**: Every CodeBrowser shares the runtime configuration and bounded request log
- **Multi-Window Support**: Single MCP server shared across all CodeBrowser windows with intelligent focus tracking
- **Active Context Awareness**: Automatic detection of which binary window is in focus, with context hints in all tool responses
- **Configurable UI**: Easy-to-use interface for managing tools and monitoring activity
- **Real-time Logging**: Track all MCP requests and responses with detailed logging
- **Dynamic Tool Management**: Enable/disable tools individually with persistent settings

## Clients

Shameless self-promotion: [GhidrAssist](https://github.com/jtang613/GhidrAssist) supports GhidrAssistMCP right out of the box.

## Screenshots

![Screenshot](https://github.com/jtang613/GhidrAssistMCP/blob/master/res/Screenshot1.png)
![Screenshot](https://github.com/jtang613/GhidrAssistMCP/blob/master/res/Screenshot2.png)

## Installation

### Prerequisites

- **Ghidra 12.0, 12.1, or 12.2 Public**, running with Java 25 or newer (extension ZIPs are specific to the selected Ghidra version)
- **An MCP Client (Like GhidrAssist)**

### Binary Release (Recommended)

1. **Download the latest release**:
   - Go to the [Releases page](https://github.com/jtang613/GhidrAssistMCP/releases)
   - Download the `.zip` for your Ghidra version. The filename ends in the product version (e.g., `GhidrAssistMCP-3.4.0.zip`).

2. **Install the extension**:
   - In Ghidra: **File → Install Extensions → Add Extension**
   - Select the downloaded ZIP file
   - Restart Ghidra when prompted

3. **Start Ghidra**:
   - The MCP runtime starts in the project manager automatically.
   - CodeBrowsers receive a shared MCP view when opened.
   - Open **Window → GhidrAssistMCP** to configure or disable the server.

### Building from Source

Source builds require Java 25 or newer. The included Gradle wrapper pins the
supported Gradle release; use it instead of a system Gradle installation.

1. **Clone the repository**:

   ```bash
   git clone <repository-url>
   cd GhidrAssistMCP
   ```

2. **Point Gradle at your Ghidra install**:
   - Set `GHIDRA_INSTALL_DIR` (environment variable), or pass `-PGHIDRA_INSTALL_DIR=<path>` when you run Gradle.

3. **Build + install**:

   Ensure Ghidra isn't running and run:

   ```bash
   ./gradlew installExtension
   ```

   This copies the built ZIP into your Ghidra install (`[GHIDRA_INSTALL_DIR]/Extensions/Ghidra`) and extracts it into your Ghidra **user** Extensions folder (replacing any existing extracted copy).

   If you need to override that location, pass `-PGHIDRA_USER_EXTENSIONS_DIR=<path>`.

4. **Restart / verify**:
   - Restart Ghidra.
   - If the plugin doesn't appear, enable it via **File → Configure → Configure Plugins** (search for "GhidrAssistMCP").

## Configuration

### Initial Setup

1. **Open the Control Panel**:
   - Window → GhidrAssistMCP

2. **Configure Server Settings**:
   - **Host**: Default is `localhost`
   - **Port**: Default is `8080`
   - **Enable/Disable**: Toggle the MCP server on/off

### Tool Management

The Configuration tab allows you to:

- **View all public tools** (107 total)
- **Enable/disable individual tools** using checkboxes
- **Save configuration** to persist across sessions
- **Monitor tool status** in real-time

## Headless Mode Quickstart

GhidrAssistMCP can also be started from Ghidra's `analyzeHeadless` launcher. This is useful when you want MCP access to a program loaded in headless Ghidra without opening the CodeBrowser UI.

First, build and install the extension so Ghidra can load the compiled classes and bundled dependencies:

```bash
cd /path/to/GhidrAssistMCP

export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1_PUBLIC
./gradlew installExtension
```

Set paths for your Ghidra install and extracted user extension. On Linux, Ghidra user extensions usually live under `~/.config/ghidra/<ghidra_profile>/Extensions`:

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_12.1_PUBLIC
export GHIDRA_USER_EXTENSIONS_DIR="$HOME/.config/ghidra/ghidra_12.1_PUBLIC/Extensions"
export GHIDRASSISTMCP_EXT="$GHIDRA_USER_EXTENSIONS_DIR/GhidrAssistMCP"
```

Import a binary and start the MCP server as a headless pre-script:

```bash
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" /tmp/ghidra-projects McpHeadless \
  -import /path/to/binary \
  -scriptPath "$GHIDRASSISTMCP_EXT/ghidra_scripts" \
  -preScript GAMCPStartServerScript.java "host=127.0.0.1" "port=8080"
```

For a binary that is already imported into the project, use `-process` instead:

```bash
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" /tmp/ghidra-projects McpHeadless \
  -process binary_name \
  -scriptPath "$GHIDRASSISTMCP_EXT/ghidra_scripts" \
  -preScript GAMCPStartServerScript.java "host=127.0.0.1" "port=8080"
```

To keep a headless MCP session open after analysis completes, run the server as a post-script with wait mode:

```bash
"$GHIDRA_INSTALL_DIR/support/analyzeHeadless" /tmp/ghidra-projects McpHeadless \
  -process binary_name \
  -scriptPath "$GHIDRASSISTMCP_EXT/ghidra_scripts" \
  -postScript GAMCPStartServerScript.java "host=127.0.0.1" "port=8080" "wait=true"
```

MCP clients can connect to:

```text
Modern HTTP      http://127.0.0.1:8080/mcp-modern
Classic HTTP     http://127.0.0.1:8080/mcp
Legacy SSE       http://127.0.0.1:8080/sse
SSE messages     http://127.0.0.1:8080/message
```

The headless MCP server runs inside the `analyzeHeadless` JVM and uses the loaded `currentProgram`. The server holds a program consumer while it is running so MCP requests do not race against program database closure. Use `wait=true` when you want `analyzeHeadless` to stay open for interactive MCP clients. A harness can also pass `completion_file=/workspace/control/session.complete`; creating that file closes the MCP server cleanly and lets Ghidra save and exit normally.

Use a post-script with `wait=true` for interactive edits. The script ends its own transaction while waiting so that each tool can commit or roll back independently. The waiting headless catalog includes one extra tool, `finish_session`. The server accepts `source_type=AI`, `max_bytes=32768`, `max_lines=300` and `max_items=100` as optional launcher script arguments.

* `save_program` checkpoints one writable program in the GUI or an existing headless project opened with `-process`. Pass an optional `program_name`. Check `changed_before`, `saved` and `status` in the result. An unchanged program reports `unchanged` without writing the file. A busy, locked or read-only program returns an error.
* `finish_session` saves an existing program, acknowledges the request and ends the waiting server. On a fresh `-import`, Ghidra creates the project file only after the script returns. In that case `save_program` reports an error and `finish_session` reports `launcher_pending` with `saved=false`. Verify the launcher's save report before relying on the import.
* In `-readOnly` mode both saving operations are refused. Use the completion file to exit. The launcher also blocks saves if Ghidra's read-only flag cannot be verified.

After installing the extension, test these paths with the symbolized C fixture from [the recovery tests](tests/recovery/README.md) and a fresh temporary project.

```bash
python3 tests/recovery/headless.py "$out/bin/c-simple" "$GHIDRASSISTMCP_EXT/ghidra_scripts"
```

Disposable static-analysis labs may pass `tool_profile=agent_lab`. This enables sandbox-local program export while arbitrary path import and Ghidra scripts remain disabled because they can expose process secrets or spawn processes. The harness owns artifact imports. Unknown profiles are rejected.

## Available tools

The public catalog contains 109 explicit tools, 102 enabled by default. [The modernization review](docs/modernization-review.md) maps every previous tool to its current name and explains the architecture and remaining improvements. Fetch `tools/list` for authoritative parameter schemas; clients should reconnect after upgrading.

| Purpose | Representative tools |
| --- | --- |
| Project lifecycle | `create_project`, `open_project`, `save_project`, `close_project` |
| Programs and project files | `get_program_info`, `list_open_programs`, `list_project_files`, `open_program`, `save_program`, `close_program` |
| Code and functions | `list_functions`, `search_functions`, `get_function_info`, `get_pseudocode`, `get_pseudocode_batch`, `get_disassembly`, `get_disassembly_range`, `get_pcode`, `get_control_flow_graph` |
| Function identity | `get_function_hash` (SHA-256), `get_function_byte_pattern` (masked prefix), `get_function_prototype` (C declaration) |
| Listing changes | `clear_code_units`, `create_data_variable`, `disassemble_bytes` |
| Binary data | `list_data_variables`, `get_data_variable`, `list_imports`, `list_exports`, `list_strings`, `list_memory_blocks`, `list_entry_points`, `get_hexdump` |
| References | `get_xrefs_to`, `get_xrefs_from`, `get_callers`, `get_callees`, `get_call_graph` |
| Comments | `get_comment`, `get_function_comment`, `list_function_comments`, `set_comment`, `set_function_comment`, `remove_comment` |
| Variables and types | `list_function_variables`, `rename_local_variable`, `set_local_variable_type`, `set_function_prototype`, `list_data_types`, `get_data_type`, `set_data_type` |
| Recovery previews | `inspect_dispatch_table`, `preview_structure`, `compare_function_signatures`, `search_string_fragments` |
| Structures and classes | `create_structure`, `set_structure_field`, `infer_structure_from_variable`, `get_structure_field_xrefs`, `list_classes`, `get_class_info` |
| Analysis | `list_analysis_options`, `set_analysis_options`, `analyze_program`, `get_analysis_status`, `cancel_analysis` |
| Jobs | `list_tasks`, `get_task_status`, `cancel_task` |

Names express the operation. Public code readers do not require a `format` selector, and comment/type/script operations do not require an `action` selector. `get_disassembly` reads existing instructions; `disassemble_bytes` changes the listing. Read and write tools have their own MCP annotations.

`import_file`, `export_program`, and the five script tools are disabled by default. Enable the specific operations in the shared Configuration view when needed. Old consolidated names are no longer exposed over HTTP; saved enabled states migrate to their replacement operations.

Use `get_data_variable` with an `address` to look up its qualified primary label directly. For a byte inside defined data, the result also includes the data item's start, qualified label, type, and length. An instruction or an undefined byte has its own `kind`. `list_data_variables` uses the same qualified labels. `list_classes` returns Ghidra class symbols, including empty and nested classes.

Use `get_disassembly_range` with an `address` and a byte `length` from 1 through 65,536 to read existing instruction starts anywhere in mapped memory. This works when a stored function body is missing or too short.

### Opening a program from the project manager

The MCP server starts when Ghidra's project manager opens, before a CodeBrowser exists. Start with:

```json
{"method":"tools/call","params":{"name":"list_project_files","arguments":{"recursive":true}}}
```

Then open a program using its project path. This launches CodeBrowser when needed:

```json
{"method":"tools/call","params":{"name":"open_program","arguments":{"name":"/binaries/example"}}}
```

When an existing program requires a Ghidra database or language upgrade, `open_program` reports the version error. Set `allow_upgrade=true` to authorize an upgrade on open.

`import_file` detects executable formats even with an explicit `language`. To load a flat image, pass `loader="raw"` and a language ID. The optional `base_address` accepts the chosen address space's syntax, including segmented values such as `c000:0000`. The result includes the saved project path. With asynchronous jobs enabled, use the returned task ID to track a long import.

### Creating, opening, saving, and closing a project

Project lifecycle tools work while only the project manager is open and return structured project identity/status fields. They require the GUI project manager; the headless launcher manages its own project.

Create a local project in an existing absolute parent directory, with a simple name that omits `.gpr` and `.rep`:

```json
{"method":"tools/call","params":{"name":"create_project","arguments":{"location":"/workspace/projects","name":"review"}}}
```

To open an existing project, use its absolute `.gpr` marker path:

```json
{"method":"tools/call","params":{"name":"open_project","arguments":{"path":"/workspace/projects/review.gpr"}}}
```

To switch projects in one call, set `save_current` to `true`. GhidrAssistMCP checks the destination, saves changed project files, tool configurations, and session state, then closes the current project and opens the requested one. The result identifies the saved source in `previous_project_path` and counts its saved files in `saved_files`.

```json
{"method":"tools/call","params":{"name":"open_project","arguments":{"path":"/workspace/projects/review.gpr","save_current":true}}}
```

Opening the same project returns `already_open`. With the default `save_current=false`, opening a different project requires closing the current one first. A failed save leaves the current project open. If the destination fails after closure, MCP attempts to restore the saved source session and reports the outcome. Set `restore_state=true` to open the destination with its saved tools and views. The default is `false`. Use `open_program` to launch CodeBrowser for a project program.

Save changed open project files and session state:

```json
{"method":"tools/call","params":{"name":"save_project","arguments":{}}}
```

Close the project after saving:

```json
{"method":"tools/call","params":{"name":"close_project","arguments":{"save":true}}}
```

`close_project` defaults to `save=false` and `discard_changes=false`; it refuses unsaved changes unless one is explicitly enabled. These options are mutually exclusive. `discard_changes=true` permits losing unsaved changes. A save failure leaves the project open and reports any files already saved. Closing with no active project returns `already_closed`. To persist changed tool templates for future sessions, set both `save=true` and `save_tool_configurations=true`. The latter defaults to false. Conflicting changes to one template or unsaved plugin data may still require manual resolution in Ghidra. Running tool commands and busy project data prevent saving or closing, including closure with discard. When another MCP operation holds the project open, the busy response names it. To check the active project during other work, read the name and marker path in `list_project_files`. The server stays reachable while the project manager remains open, so a client can open the next project using the same connection.

### Reading pseudocode and function identity

```json
{"method":"tools/call","params":{"name":"get_pseudocode","arguments":{"function":"main","program_name":"/binaries/example"}}}
```

Use `get_disassembly` with the same arguments for assembly. `get_function_hash` computes SHA-256 over the function's body bytes; `get_function_byte_pattern` preserves the previous masked-prefix representation. `get_function_prototype` returns the stored declaration, calling convention and signature source. A `DEFAULT` signature can report zero parameters even when the decompiler recovers arguments. Compare `list_function_variables` and `get_pseudocode`.

`get_class_info` accepts a qualified class name and reports known structure fields, methods and resolved table slots. Offsets are relative to the first callable slot. `get_callees` lists indirect call sites separately from known functions. See the [recovery corpus and findings](tests/recovery/README.md) for test programs, limits and repeatable checks.

### Response limits and continuation

The shared Configuration view controls the default read budget. The initial values are 32 KiB, 300 lines and 100 items. Override them per call with `max_bytes` (1,024 to 262,144), `max_lines` or `max_items`. The byte budget includes the serialized MCP tool result, excluding the transport envelope. Existing domain selectors such as `offset` and `limit` still select the underlying data. The script reader retains its existing `max_bytes` source-file limit.

`get_pseudocode`, `get_disassembly`, `get_disassembly_range`, `get_pcode` and `get_data_type` support one-based `start_line`. Output lines include the tool heading and exclude the active-program context. Batch pseudocode keeps its per-function line selection. `get_data_type` groups implicit structure padding into gap ranges by default. Set `compact=false` for individual components.

```json
{"name":"get_disassembly","arguments":{"function":"main","start_line":1,"max_lines":40}}
```

Small results retain their original shape. A paged response reports `page_kind`, `truncated`, `complete`, `offset` and `continuation` in structured content. Repeat the same arguments with the returned `continuation` until it is null. For background jobs, pass the token with the same `task_id` to `get_task_status`. A changed result or budget can invalidate the token. Restart from the first page if that happens.

Text pages contain the selected lines after a page heading. A very long line can span pages. Structured pages return `fields` with JSON Pointer paths and typed values. Concatenate split string values for the same path in UTF-16 offset order. Page completion refers to the selected result, so check domain-specific item limits separately. These limits bound the response sent to the client. A tool may still compute its full result internally.

### Provenance and clearing listing definitions

The default mutation source is `AI` where Ghidra supports it and `ANALYSIS` otherwise. Change the server default in Configuration or supply `source_type` on a supported call. The choices are `AI`, `ANALYSIS` and `USER_DEFINED` as available. The selected source is returned in `_meta.source_type`. The policy covers symbol renames, variable types, function prototypes, inferred structure assignments and optional names on new functions and data. A batch rename uses one policy for all entries. Existing user-defined symbols and signatures require explicit `overwrite_user_defined=true`. Structure field names and comments have no Ghidra symbol provenance.

Call `clear_code_units` with an `address` and byte `length` to preview the affected definitions. A range expands to whole code units and can span up to 65,536 bytes. Review the range, counts, functions and up to 100 unit descriptions. Repeat with `preview=false` to clear definitions transactionally. If the range intersects any functions, `remove_functions=true` also removes their entire function definitions, including local variables. The underlying bytes remain intact. Ordinary listing comments and labels are retained.

### Read-only recovery tools

All four tools accept an optional `program_name` and return JSON in `structuredContent`. Use the exact project path when multiple programs are open. The examples below use the [billing fixtures](tests/recovery/README.md). Rebuilds can change addresses.

| Tool | Example arguments | Reading the result |
| --- | --- | --- |
| `inspect_dispatch_table` | `{"program_name":"/cpp-moderate","address":"0x4013b0","abi":"itanium"}` | Each slot includes its header-relative byte offset, address, target and resolution status. Use `call_site` alone to trace a computed call, or supply both to compare a candidate with the observed displacement. |
| `preview_structure` | `{"function":"quote_meter","variable_name":"m","structure_name":"MeterPreview"}` | Review access evidence, conflicting widths and index scales. Edit the proposed name and size for `create_structure`, then review individual `proposal.fields` entries for `set_structure_field`. |
| `compare_function_signatures` | `{"function":"main.totalLedger","max_callers":4}` | Compare database and decompiler parameters with direct caller evidence. To preview changes, pass `renames` mapping returned keys to proposed names. Keys include the function entry, parameter index and storage. |
| `search_string_fragments` | `{"text":"meter.rs","encoding":"UTF-8","limit":20}` | Check the containing object and `fragment_offset` from each reference target to the match. Length candidates are hints. |

These tools leave the database unchanged. Applying types, creating a missing function or renaming a variable requires a separate edit call.

For grouped reads, `get_pseudocode_batch` accepts a nonempty list of function names, qualified names, or addresses in one program and shares one configured decompiler session:

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_pseudocode_batch","arguments":{"functions":["0x401000","0x401080"],"program_name":"/binaries/example"},"_meta":{"progressToken":"batch-a"}}}
```

The batch requests all source by default, subject to the shared read budget. Optional `start_line` and `max_lines` select a one-based page for each function. Every item reports its returned range, total line count, completeness, and any error. Successful entries include the exact returned source in `structuredContent.results[].code`. Text clients receive the same page as readable pseudocode. Use addresses to select functions whose names repeat.

`get_pseudocode_batch` returns its complete result on the original request, with or without a progress token. An optional string or integer `_meta.progressToken` enables native MCP progress. Counts report completed entries and the total requested, including aliases and per-function errors; native decompiler counters cannot reset the batch count. The client timeout applies to the whole batch. See the native progress section below.

Batch decompiler sessions and repeated-function results are reused within a request; batches do not enter the cross-request response cache.

Long-running operations normally return a job ID when async execution is enabled. Poll `get_task_status` with `task_id` to retrieve the result, or `cancel_task` to cancel. These tools are an application job API, separate from the optional MCP Tasks extension.

### Native MCP progress

By default, `analyze_program`, `rename_symbols_batch`, and `get_pseudocode_batch` return their result on the original request on both HTTP transports, without `get_task_status` polling. An optional string or integer progress token in request metadata enables native progress updates:

```json
{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"analyze_program","arguments":{"scope":"current","mode":"changes","program_name":"/binaries/example"},"_meta":{"progressToken":"analysis-a"}}}
```

Ghidra's existing analysis progress is sent through SDK-native `notifications/progress`, correlated with the original token and mapped to 0–100 percent, including `scope="all_open"`. Batch renames advance only when an item's success or failure is settled; queued variable renames finish after their grouped decompilation and per-item transactions. Result order and partial-success reporting are preserved. Intermediate updates are coalesced; initial and final progress are preserved. Progress reaching its declared total means processing finished; the final tool result still reports operation errors.

Without a supported token, these tools still return their final result directly and send no progress notifications. The client's request timeout applies to the whole operation. Notifications stop before the final response, and a failed notification channel does not discard the computation. See the MCP [progress contract](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/progress).

For clients with a short request timeout, `analyze_program(background=true)` returns a task ID when asynchronous jobs are enabled. Poll `get_task_status` to retrieve the outcome. A successful full, unrestricted analysis sets Ghidra's program-wide analyzed flag. Range and pending-change runs preserve its previous value. `cancel_analysis` requests cancellation and reports whether Ghidra is still analyzing.

Protocol-level request cancellation is deferred; this feature does not add a `notifications/cancelled` handler. Existing application jobs still support `cancel_task`.

### Program and cursor context

Use `list_open_programs` to obtain exact project paths for `program_name`. Missing or ambiguous explicit targets return an error. Cursor queries refer to the focused CodeBrowser and do not accept a separate program selector. Project operations do not need a loaded program; `import_file.program_name` names the imported program.

Responses carry context information while preserving MCP error flags, structured data, and other content. For example:

```text
[Context] Operating on: example | Active window: another_program

<tool result>
```

## Shared runtime and views

One application runtime owns the server, backend, configuration, and bounded log. Ghidra requires a plugin adapter and UI provider per window; each is a view of that same runtime. Views replay the shared log when opened, configuration saves refresh every view, and “Clear Shared Log” clears it everywhere. Closing any or all CodeBrowsers leaves the server running while the project manager remains open.

The module initializer attaches the project-manager application plugin, including for existing saved profiles. It skips headless Ghidra, which uses the launcher described above. The application plugin automatically attaches MCP views to CodeBrowsers, and `open_program` uses public Ghidra ToolServices and ProgramManager APIs to launch or reuse a browser.

## MCP protocol support

Choose the endpoint that matches your client. All routes share one server, program selection, tool settings, jobs and write safeguards. Changes to enabled tools take effect without restarting Ghidra.

| Client behavior | Endpoint | Protocol |
| --- | --- | --- |
| Sends per-request metadata, optionally calls `server/discover` | `/mcp-modern` | `2026-07-28` |
| Sends `initialize` over Streamable HTTP | `/mcp` | Negotiates up to `2025-11-25` |
| Opens an SSE connection before posting messages | `/sse` and `/message` | `2024-11-05` |

The [modern endpoint](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) handles self-contained POST requests. Use a compatible client to supply protocol version, client capabilities and identity in `params._meta` and mirror the required values in headers. It does not use `initialize` or issue session IDs. Clients can use `subscriptions/listen` for tool catalog changes. Progress can still stream on the response to a tool call. Disconnecting does not roll back a running synchronous operation.

**Migration to 4.0.0.** Both initialization-based transports remain available throughout 3.x. Retiring them is a tier-1 goal for 4.0.0. Upgrade the client before switching its URL. Verify discovery, `tools/list` and a read-only call on `/mcp-modern` first. Never automatically replay a write on another endpoint after a timeout or disconnect. See the [migration notes](docs/modernization-review.md#version-340).

Six program resource templates expose metadata, functions, strings, imports, exports, and segments. Seven prompts cover function analysis, documentation, data flow, network data, defensive vulnerability review, comparison, and structure inference. Prompt guidance uses the explicit tool catalog.

## Development

### Project Structure

```plaintext
src/main/java/ghidrassistmcp/
├── GhidrAssistMCPInitializer.java # Application bootstrap
├── GhidrAssistMCPApplicationPlugin.java # Project-manager owner
├── GhidrAssistMCPPlugin.java      # CodeBrowser adapter
├── GhidrAssistMCPManager.java     # Singleton coordinator
├── GhidrAssistMCPProvider.java    # UI provider with tabs
├── GhidrAssistMCPServer.java      # Shared HTTP server and classic transports
├── ModernEndpoint.java             # Stateless MCP adapter
├── GhidrAssistMCPBackend.java     # Backend tool/resource/prompt management
├── McpBackend.java                # Backend interface
├── McpTool.java                   # Tool interface
├── McpEventListener.java          # Event notification interface
├── cache/                         # Caching system
├── project/                       # GUI project lifecycle controller
├── tasks/                         # Async task system
├── resources/                     # MCP resources
├── prompts/                       # MCP prompts
└── tools/                         # Tool implementations
```

### Adding New Tools

1. **Implement McpTool interface**:

   ```java
   public class MyCustomTool implements McpTool {
       @Override
       public String getName() { return "my_custom_tool"; }

       @Override
       public String getDescription() { return "Description"; }

       @Override
       public boolean isReadOnly() { return true; }

       @Override
       public boolean isLongRunning() { return false; }

       @Override
       public boolean isCacheable() { return true; }

       @Override
       public McpSchema.JsonSchema getInputSchema() { /* ... */ }

       @Override
       public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program program) {
           // Implementation; use isError(true) for operation failures
       }
   }
   ```

2. **Register in backend** (after built-in catalog rationalization):

   ```java
   // In GhidrAssistMCPBackend constructor
   registerTool(new MyCustomTool());
   ```

### Build Commands

```bash
# Clean build
./gradlew clean

# Build extension zip (written to dist/)
./gradlew buildExtension

# Install (extract) extension into the Ghidra user Extensions directory
./gradlew installExtension

# Uninstall (delete extracted directory from the Ghidra user Extensions directory)
./gradlew uninstallExtension

# Build/install with specific Ghidra path (required if GHIDRA_INSTALL_DIR isn't set)
./gradlew -PGHIDRA_INSTALL_DIR=/path/to/ghidra installExtension

# Debug build
./gradlew buildExtension --debug
```

### Dependencies

- **MCP SDK**: `io.modelcontextprotocol.sdk:mcp-core:2.2.1` and `mcp-json-jackson2:2.2.1`
- **Jetty Server**: `12.1.14` with EE11 servlet support (HTTP/SSE transport)
- **Jackson**: `2.21.1` (annotations `2.21`) (JSON processing)
- **Ghidra API**: Bundled with Ghidra installation

The SDK, JSON, HTTP, and supporting runtime libraries are bundled into one jar under private package names. This prevents Ghidra's older Jackson and SLF4J classes, or another extension's dependencies, from overriding the server's selected versions. Historical generated `lib/` jars are excluded from the ZIP.

## Logging

### UI Logging

The **Log** tab provides real-time monitoring:

- **Session Events**: Server start/stop, program changes
- **Tool Requests**: `REQ: tool_name {parameters...}`
- **Tool Responses**: `RES: tool_name {response...}`
- **Error Messages**: Failed operations and diagnostics
- **Cache Hits**: When cached results are returned

### Console Logging

Detailed logging in Ghidra's console:

- Tool registration and initialization
- MCP server lifecycle events
- Async task execution and completion
- Cache statistics
- Database transaction operations
- Error stack traces and debugging information

## Troubleshooting

### Common Issues

#### Server Won't Start

- Check if port 8080 is available
- Verify Ghidra installation path
- Examine console logs for errors

#### Tools Not Appearing

- Ensure plugin is enabled
- Check Configuration tab for tool status
- Verify backend initialization in logs

#### MCP Client Connection Issues

- Confirm server is running (check GhidrAssistMCP window)
- Test connection: `curl http://localhost:8080/sse`
- Check firewall settings

#### Tool Execution Failures

- Verify program is loaded in Ghidra
- Check tool parameters are correct
- Review error messages in Log tab

#### Async Task Issues

- Use `get_task_status` to check task state
- Use `list_tasks` to see all tasks
- Use `cancel_task` if a task is stuck

### Debug Mode

Enable debug logging by adding to Ghidra startup:

```bash
-Dlog4j.logger.ghidrassistmcp=DEBUG
```

## Contributing

1. **Fork the repository**
2. **Create a feature branch**: `git checkout -b feature-name`
3. **Make your changes** with proper tests
4. **Follow code style**: Use existing patterns and conventions
5. **Submit a pull request** with detailed description

### Code Standards

- **Java 25 baseline** for builds and runtime validation
- **Proper exception handling** with meaningful messages
- **Transaction safety** for all database operations
- **Thread safety** for UI operations
- **Comprehensive documentation** for public APIs
- **Explicit operation names** and focused schemas over shared implementations

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- **NSA/Ghidra Team** for the excellent reverse engineering platform
- **Anthropic** for the Model Context Protocol specification

---

**Questions or Issues?**

Please open an issue on the project repository for bug reports, feature requests, or questions about usage and development.
