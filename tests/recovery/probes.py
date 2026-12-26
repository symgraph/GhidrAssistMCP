"""Compare recovered code at the same measured addresses before any naming edits."""
import re
import subprocess


def targets(path):
    symbols = subprocess.check_output(["nm", "-C", str(path).removesuffix("-stripped")], text=True)
    for line in symbols.splitlines():
        if any(name in line for name in ("quote_meter", "quote_tariff", "quoteMeter",
                                         "total_ledger", "totalLedger", "Invoice::total")):
            yield "0x" + line.split()[0].lstrip("0")


def probe(call, path):
    def read(tool, *, required=True, **args):
        return call(tool, program_name="/" + path.name, required=required, **args)

    read("get_program_info")
    read("search_strings", pattern="meter.")
    read("search_functions", search_term="quote")
    read("list_data_types", filter="Meter")
    read("list_classes", pattern="billing")
    addresses = list(targets(path))
    if len(addresses) != (2 if "moderate" in path.name else 1):
        raise RuntimeError(f"Unexpected target addresses in {path}: {addresses}")
    for address in addresses:
        output = {}
        for tool in ("get_function_info", "get_function_prototype", "list_function_variables",
                     "get_function_stack_layout", "get_callers", "get_callees", "get_pseudocode",
                     "get_disassembly", "get_control_flow_graph", "get_pcode"):
            output[tool] = read(tool, function=address)
        read("get_xrefs_to", address=address)
        if "signature_source" not in output["get_function_prototype"]:
            raise RuntimeError(f"Missing signature provenance for {path} at {address}")
        indices = [int(i) for i in re.findall(r"\(param (\d+)\)", output["list_function_variables"])]
        if not indices or indices != sorted(indices):
            raise RuntimeError(f"Missing or unordered parameters for {path} at {address}")
        if "code **" in output["get_pseudocode"] and "Indirect call sites" not in output["get_callees"]:
            raise RuntimeError(f"Missing indirect call sites for {path} at {address}")

    stripped = path.name.endswith("-stripped")
    if path.name.startswith("cpp-"):
        classes = ["Linear", "Tiered"] if "moderate" in path.name else ["Linear"]
        for cls in classes:
            result = read("get_class_info", class_name="billing::" + cls, required=not stripped)
            if not stripped and ("Virtual Functions (4)" not in result or "Fields (" not in result):
                raise RuntimeError(f"Incomplete class recovery for {cls} in {path}")
    if path.name.startswith("c-"):
        if stripped:
            read("infer_structure_from_variable", function=addresses[0], variable_name="param_1")
        layout = read("get_data_type", name="astruct" if stripped else "Meter")
        fields = re.findall(r"\+0x([0-9a-fA-F]+)\s+\[\s*(\d+)\]", layout)
        if [(int(offset, 16), int(size)) for offset, size in fields] != [
                (0, 4), (4, 2), (6, 1), (7, 1), (8, 8)]:
            raise RuntimeError(f"Unexpected meter layout in {path}: {layout}")
