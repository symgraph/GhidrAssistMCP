package ghidrassistmcp.tools;

import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.listing.Program;
import ghidrassistmcp.McpTool;
import io.modelcontextprotocol.spec.McpSchema;

public class CreateDataVarTool implements McpTool {

    @Override
    public boolean isReadOnly() { return false; }

    @Override
    public boolean isIdempotent() { return true; }

    @Override
    public String getName() { return "create_data_var"; }

    @Override
    public String getDescription() { return "Create a defined data variable at a specific address"; }

    @Override
    public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object",
            Map.of(
                "address", Map.of("type", "string", "description", "Address for the data variable"),
                "data_type", Map.of("type", "string", "description", "Data type name"),
                "name", Map.of("type", "string", "description", "Optional name for the data variable")
            ),
            List.of("address", "data_type"), null, null, null);
    }

    @Override
    public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program currentProgram) {
        if (currentProgram == null) {
            return McpSchema.CallToolResult.builder().addTextContent("No program currently loaded").build();
        }

        String addressStr = (String) arguments.get("address");
        String dataTypeName = (String) arguments.get("data_type");
        String name = (String) arguments.get("name");

        Address address;
        try { address = currentProgram.getAddressFactory().getAddress(addressStr); }
        catch (Exception e) {
            return McpSchema.CallToolResult.builder().addTextContent("Invalid address: " + addressStr).build();
        }

        DataTypeManager dtm = currentProgram.getDataTypeManager();
        DataType dataType = dtm.getDataType("/" + dataTypeName);
        if (dataType == null) dataType = dtm.getDataType(dataTypeName);
        if (dataType == null) {
            return McpSchema.CallToolResult.builder().addTextContent("Data type not found: " + dataTypeName).build();
        }

        int txId = currentProgram.startTransaction("Create Data Variable");
        try {
            if (dataType.getLength() > 0) {
                currentProgram.getListing().clearCodeUnits(address, address.add(dataType.getLength() - 1), false);
            }
            currentProgram.getListing().createData(address, dataType);

            if (name != null && !name.isEmpty()) {
                var policy = MutationPolicy.from(arguments);
                policy.check(currentProgram.getSymbolTable().getPrimarySymbol(address));
                currentProgram.getSymbolTable().createLabel(address, name, policy.source());
            }

            currentProgram.endTransaction(txId, true);
            return McpSchema.CallToolResult.builder()
                .addTextContent("Created " + dataType.getName() + " at " + addressStr +
                    (name != null ? " named '" + name + "'" : ""))
                .build();
        } catch (Exception e) {
            currentProgram.endTransaction(txId, false);
            return McpSchema.CallToolResult.builder().addTextContent("Error: " + e.getMessage()).build();
        }
    }
}
