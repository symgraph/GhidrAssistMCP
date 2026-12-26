"""Run the recovery probes against a local Streamable HTTP GhidrAssistMCP server."""
import argparse
import itertools
import json
import time
from pathlib import Path
from urllib.parse import urlsplit

import requests

from probes import probe, targets


class Client:
    def __init__(self, url, log):
        self.url = url
        self.log = log
        self.ids = itertools.count(1)
        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers["Accept"] = "application/json, text/event-stream"
        self.modern = urlsplit(url).path == "/mcp-modern"
        if self.modern:
            discovery = self.rpc("server/discover")
            if "2026-07-28" not in discovery["supportedVersions"]:
                raise RuntimeError("Modern MCP revision unavailable")
            return
        hello = self.rpc("initialize", protocolVersion="2025-11-25", capabilities={},
                         clientInfo={"name": "recovery-tests", "version": "1"})
        self.session.headers["MCP-Protocol-Version"] = hello["protocolVersion"]
        self.rpc("notifications/initialized")

    def rpc(self, method, **params):
        headers = {}
        if self.modern:
            params.setdefault("_meta", {}).update({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {},
                "io.modelcontextprotocol/clientInfo": {"name": "recovery-tests", "version": "1"},
            })
            headers = {"MCP-Protocol-Version": "2026-07-28", "Mcp-Method": method}
            if method in ("tools/call", "prompts/get"):
                headers["Mcp-Name"] = params["name"]
            elif method == "resources/read":
                headers["Mcp-Name"] = params["uri"]
        body = dict(jsonrpc="2.0", method=method, params=params)
        if not method.startswith("notifications/"):
            body["id"] = next(self.ids)
        with self.session.post(self.url, json=body, headers=headers, stream=True, timeout=600) as response:
            response.raise_for_status()
            if not self.modern and "Mcp-Session-Id" in response.headers:
                self.session.headers["Mcp-Session-Id"] = response.headers["Mcp-Session-Id"]
            if "id" not in body:
                return
            if "event-stream" in response.headers.get("Content-Type", ""):
                for line in response.iter_lines(chunk_size=1):
                    if line.startswith(b"data:"):
                        result = json.loads(line[5:])
                        if result.get("id") == body["id"]:
                            break
                else:
                    raise RuntimeError("Missing response")
            else:
                result = response.json()
            if "error" in result:
                raise RuntimeError(result["error"])
            return result["result"]

    def call(self, tool, *, required=False, **args):
        for _ in range(12):
            r = self.rpc("tools/call", name=tool, arguments=args)
            out = "\n".join(c["text"] for c in r["content"] if c["type"] == "text")
            with self.log.open("a") as f:
                print(json.dumps([tool, args, r]), file=f)
            if "task_id" in (r.get("structuredContent") or {}):
                raise RuntimeError("This runner requires synchronous tool execution")
            if not r.get("isError"):
                return out
            if tool in ("save_project", "close_project") and ("busy" in out or "running a command" in out):
                time.sleep(1)
                continue
            if required:
                raise RuntimeError(out)
            print(tool, out[:250], flush=True)
            return out
        raise RuntimeError(out)


def exercise(client, root, lang, save_tools=False):
    def require(tool, **args):
        return client.call(tool, required=True, **args)

    def close():
        options = {"save_tool_configurations": True} if save_tools else {}
        require("close_project", save=True, **options)

    marker = root / (lang + "_lab.gpr")
    paths = [root / "bin" / f"{lang}-{mode}{suffix}"
             for mode in ("moderate", "simple") for suffix in ("", "-stripped")]
    for path in paths:
        if not path.is_file():
            raise FileNotFoundError(path)
    require("create_project", name=marker.stem, location=str(root))
    for path in paths:
        print(path.name, flush=True)
        require("import_file", file_path=str(path))
        require("analyze_program", program_name="/" + path.name)
        require("save_project")
        probe(client.call, path)

    if lang == "c":
        path = paths[1]
        args = dict(program_name="/" + path.name)
        fn = next(targets(path))
        for offset, field in [(0, "units"), (4, "rate"), (6, "active"), (7, "zone"), (8, "label")]:
            require("rename_structure_field", structure_name="astruct", offset=offset,
                    new_field_name=field, **args)
        require("rename_function", function=fn, new_name="quote_meter", **args)
        for old, new in [("param_1", "meter"), ("param_2", "credit"), ("param2", "gross")]:
            require("rename_local_variable", function=fn, variable_name=old, new_name=new, **args)
    close()
    require("open_project", path=str(marker), restore_state=True)
    files = require("list_project_files")
    for path in paths:
        if "/" + path.name not in files:
            raise RuntimeError("Missing project file " + path.name)
    if lang == "c":
        body = require("get_pseudocode", function="quote_meter", **args)
        for expected in ["meter->units", "meter->rate", "meter->label", "credit", "gross"]:
            if expected not in body:
                raise RuntimeError("Edit missing after reopen: " + expected)
    close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("root", type=Path, help="Local directory containing bin/ and no existing test projects")
    parser.add_argument("languages", nargs="+", choices=["c", "cpp", "go", "rust"])
    parser.add_argument("--save-tool-configurations", action="store_true",
                        help="Allow Ghidra to persist changed tool templates when closing")
    args = parser.parse_args()
    root = args.root.resolve()
    client = Client(args.url, root / "live.jsonl")
    for language in args.languages:
        exercise(client, root, language, args.save_tool_configurations)
