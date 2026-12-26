"""Exercise persistence over HTTP using a locally installed 3.3.0+ extension."""
import argparse
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from live import Client


def exercise(launcher, binary, scripts, root, mode, endpoint="mcp"):
    # The server receives only this test project. Existing projects are never opened.
    assert binary.name == "c-simple"
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    cmd = [str(launcher), str(root), "SaveTest"]
    if mode == "import":
        cmd.extend(["-import", str(binary)])
    else:
        cmd.extend(["-process", binary.name, "-noanalysis"])
    if mode == "readonly":
        cmd.append("-readOnly")
    done = root / f"{mode}.done"
    log = root / f"{mode}.log"
    cmd.extend(["-scriptPath", str(scripts), "-postScript", "GAMCPStartServerScript.java",
                "host=127.0.0.1", f"port={port}", "wait=true", f"completion_file={done}"])
    with log.open("w") as out:
        proc = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)
        try:
            for _ in range(240):
                if proc.poll() is not None:
                    raise RuntimeError(log.read_text()[-2000:])
                if "wait mode enabled" in log.read_text():
                    break
                time.sleep(0.5)
            else:
                raise TimeoutError(f"Server did not start. See {log}")
            client = Client(f"http://127.0.0.1:{port}/{endpoint}", root / "requests.jsonl")

            def call(name, expect_error=False, **args):
                result = client.rpc("tools/call", name=name, arguments=args)
                if bool(result.get("isError")) != expect_error:
                    raise RuntimeError(f"{name} failed validation: {result}")
                return result

            if mode == "readonly":
                for tool in ("save_program", "finish_session"):
                    result = call(tool, expect_error=True)
                    assert "Read-only launcher" in str(result), result
                return
            if mode == "import":
                result = call("rename_function", function="quote_meter", new_name="first_name")
                assert result["_meta"]["source_type"] in ("AI", "ANALYSIS")
                call("save_program", expect_error=True)
            elif mode == "save":
                call("rename_function", function="first_name", new_name="second_name", source_type="USER_DEFINED")
                saved = call("save_program")["structuredContent"]
                assert saved["saved"] and saved["changed_before"]
                unchanged = call("save_program")["structuredContent"]
                assert unchanged["status"] == "unchanged"
            else:
                call("get_function_info", function="second_name")
                result = call("rename_function", expect_error=True, function="second_name", new_name="blocked")
                assert "overwrite_user_defined" in str(result)
            status = call("finish_session")["structuredContent"]
            assert status["finish_requested"]
            assert status["status"] == ("launcher_pending" if mode == "import" else "unchanged")
            if proc.wait(timeout=60) != 0:
                raise RuntimeError(log.read_text()[-2000:])
        finally:
            done.touch()
            proc.wait(timeout=60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="Path to the symbolized c-simple from build.sh")
    parser.add_argument("scripts", type=Path, help="Installed GhidrAssistMCP ghidra_scripts directory")
    parser.add_argument("--modern", action="store_true", help="Exercise 3.4+ stateless /mcp-modern")
    args = parser.parse_args()
    launcher = Path(os.environ["GHIDRA_INSTALL_DIR"]) / "support/analyzeHeadless"
    root = Path(tempfile.mkdtemp(prefix="mcp-save-"))
    print(f"Project and logs in {root}", flush=True)
    for phase in ("import", "save", "verify", "readonly"):
        exercise(launcher, args.binary.resolve(), args.scripts.resolve(), root, phase,
                 "mcp-modern" if args.modern else "mcp")
        print(f"{phase} passed", flush=True)
