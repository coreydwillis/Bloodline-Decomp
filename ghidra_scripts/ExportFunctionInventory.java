// Export function metadata only. Run inside a private Ghidra project.
// @category Bloodline
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.io.BufferedWriter;

public class ExportFunctionInventory extends GhidraScript {
    private String csv(String value) {
        return "\"" + value.replace("\"", "\"\"") + "\"";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            printerr("Pass a new output CSV path in the private local directory.");
            return;
        }
        Path output = Path.of(args[0]);
        try (BufferedWriter writer = Files.newBufferedWriter(output,
                StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            writer.write("entry,name,bodyAddresses,thunk,symbolSource\n");
            FunctionIterator functions = currentProgram.getFunctionManager().getFunctions(true);
            while (functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                writer.write(csv(function.getEntryPoint().toString()) + "," +
                    csv(function.getName()) + "," + function.getBody().getNumAddresses() + "," +
                    function.isThunk() + "," + csv(function.getSymbol().getSource().toString()) + "\n");
            }
        }
        println("Function metadata exported to " + output);
    }
}
