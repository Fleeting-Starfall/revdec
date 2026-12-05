// Decompile a binary's functions into a JSON file for revdec.
//
// Invoked by revdec/backends/ghidra_backend.py through analyzeHeadless:
//
//   analyzeHeadless <projdir> <projname> -import <file> \
//       -scriptPath <revdec/ghidra_scripts> \
//       -postScript DecompileAll.java <out.json> <max_functions> <per_func_timeout> <symbols.txt>
//
// The script:
//   * skips thunks / external / undefined functions,
//   * always decompiles the entry-point function first, then the largest
//     functions (by body address count) up to <max_functions>,
//   * writes {"program", "image_base", "total_functions", "decompiled",
//     "functions": [{"name","entry","size","code","callees"}]}.
//
// @category revdec

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.io.FileWriter;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Set;

public class DecompileAll extends GhidraScript {

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String outPath = args.length > 0 ? args[0] : "/tmp/revdec_ghidra.json";
        int limit = 50;
        int perFunctionTimeout = 60;
        if (args.length > 1) {
            try {
                limit = Integer.parseInt(args[1]);
            } catch (NumberFormatException nfe) {
                limit = 50;
            }
        }
        if (args.length > 2) {
            try {
                perFunctionTimeout = Integer.parseInt(args[2]);
            } catch (NumberFormatException nfe) {
                perFunctionTimeout = 60;
            }
        }

        // Optional recovered-name map (class/method selectors, Swift symbols)
        // exported by the backend before Ghidra runs.  Renaming the functions
        // first makes the decompiled C call the real selectors instead of
        // FUN_xxxxxxxx.
        if (args.length > 3 && args[3] != null && !args[3].isEmpty()) {
            importSymbols(args[3]);
        }

        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.toggleParamMeasures(false);
        decompiler.setSimplificationStyle("decompile");
        boolean opened = decompiler.openProgram(currentProgram);
        if (!opened) {
            writeText(outPath, "{\"error\": \"decompiler could not open program\"}");
            println("revdec: DecompInterface.openProgram failed");
            return;
        }

        FunctionManagerWrapper manager = new FunctionManagerWrapper(currentProgram);
        Address entryPoint = findEntryPoint();
        Function entryFunction = entryPoint != null
                ? currentProgram.getFunctionManager().getFunctionContaining(entryPoint)
                : null;

        List<Function> functions = manager.decompilableFunctions();
        final java.util.Map<Function, Long> sizes = new java.util.HashMap<Function, Long>();
        for (Function function : functions) {
            sizes.put(function, manager.bodySize(function));
        }
        Collections.sort(functions, new Comparator<Function>() {
            @Override
            public int compare(Function first, Function second) {
                Long a = sizes.get(first);
                Long b = sizes.get(second);
                long left = a != null ? a.longValue() : 0L;
                long right = b != null ? b.longValue() : 0L;
                return Long.compare(right, left);
            }
        });

        List<Function> selected = new ArrayList<Function>();
        if (entryFunction != null && manager.isDecompilable(entryFunction)) {
            selected.add(entryFunction);
        }
        for (Function function : functions) {
            if (selected.size() >= limit) {
                break;
            }
            if (!selected.contains(function)) {
                selected.add(function);
            }
        }

        StringBuilder json = new StringBuilder(1 << 20);
        json.append("{\n");
        json.append("  \"program\": \"").append(escape(currentProgram.getName())).append("\",\n");
        json.append("  \"image_base\": ").append(currentProgram.getImageBase().getOffset()).append(",\n");
        json.append("  \"executable_path\": \"")
                .append(escape(currentProgram.getExecutablePath())).append("\",\n");
        json.append("  \"total_functions\": ").append(functions.size()).append(",\n");
        json.append("  \"functions\": [\n");

        int decompiled = 0;
        for (int index = 0; index < selected.size(); index++) {
            Function function = selected.get(index);
            String code = "";
            try {
                DecompileResults results = decompiler.decompileFunction(
                        function, perFunctionTimeout, monitor);
                if (results != null && results.decompileCompleted()
                        && results.getDecompiledFunction() != null) {
                    code = results.getDecompiledFunction().getC();
                } else if (results != null && results.getErrorMessage() != null) {
                    code = "/* decompile failed: "
                            + results.getErrorMessage().replace("\n", " ") + " */";
                }
            } catch (Exception exception) {
                code = "/* decompile exception: "
                        + String.valueOf(exception.getMessage()).replace("\n", " ") + " */";
            }
            if (code == null) {
                code = "";
            }
            if (index > 0) {
                json.append(",\n");
            }
            json.append("    {");
            json.append("\"name\": \"").append(escape(function.getName())).append("\", ");
            json.append("\"entry\": ").append(function.getEntryPoint().getOffset()).append(", ");
            json.append("\"size\": ").append(manager.bodySize(function)).append(", ");
            json.append("\"code\": \"").append(escape(code)).append("\", ");
            json.append("\"callees\": [");
            boolean first = true;
            try {
                Set<Function> callees = function.getCalledFunctions(monitor);
                for (Function callee : callees) {
                    if (!first) {
                        json.append(", ");
                    }
                    json.append(callee.getEntryPoint().getOffset());
                    first = false;
                }
            } catch (Exception ignored) {
                // callee discovery is best-effort
            }
            json.append("]}");
            if (!code.isEmpty()) {
                decompiled++;
            }
        }
        json.append("\n  ],\n");
        json.append("  \"decompiled\": ").append(decompiled).append("\n");
        json.append("}\n");
        decompiler.dispose();
        writeText(outPath, json.toString());
        println("revdec: decompiled " + decompiled + " of " + selected.size()
                + " selected functions (of " + functions.size() + " total) -> "
                + outPath);
    }

    // ------------------------------------------------------------- helpers
    /** Entry point via registered external entry points (Ghidra 12 API). */
    private void importSymbols(String path) {
        java.io.File file = new java.io.File(path);
        if (!file.isFile()) {
            return;
        }
        int applied = 0;
        try {
            java.util.List<String> lines = java.nio.file.Files.readAllLines(file.toPath());
            for (String line : lines) {
                int tab = line.indexOf('\t');
                if (tab <= 0) {
                    continue;
                }
                String addressText = line.substring(0, tab).trim();
                String name = line.substring(tab + 1).trim();
                if (name.isEmpty()) {
                    continue;
                }
                try {
                    Address address = toAddr(addressText);
                    if (address == null) {
                        continue;
                    }
                    Function function = getFunctionAt(address);
                    if (function == null) {
                        function = createFunction(address, name);
                    } else {
                        function.setName(name,
                                ghidra.program.model.symbol.SourceType.IMPORTED);
                    }
                    applied++;
                } catch (Exception ignored) {
                    // address not mapped / duplicate name: keep going
                }
            }
        } catch (IOException exc) {
            println("revdec: symbol import failed: " + exc);
        }
        println("revdec: imported " + applied + " recovered symbol(s)");
    }

    private Address findEntryPoint() {
        try {
            AddressIterator iterator =
                    currentProgram.getSymbolTable().getExternalEntryPointIterator();
            if (iterator != null) {
                while (iterator.hasNext()) {
                    Address address = iterator.next();
                    if (address != null) {
                        return address;
                    }
                }
            }
        } catch (Exception ignored) {
            // no entry point information: fall back to largest-first selection
        }
        return null;
    }

    private static void writeText(String path, String text) throws IOException {
        FileWriter writer = new FileWriter(path);
        try {
            writer.write(text);
            writer.flush();
        } finally {
            writer.close();
        }
    }

    private static String escape(String text) {
        if (text == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(text.length() + 32);
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            switch (ch) {
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (ch < 0x20) {
                        out.append(String.format("\\u%04x", (int) ch));
                    } else {
                        out.append(ch);
                    }
            }
        }
        return out.toString();
    }

    /** Small wrapper so the script body stays readable. */
    private static final class FunctionManagerWrapper {
        private final ghidra.program.model.listing.Program program;

        FunctionManagerWrapper(ghidra.program.model.listing.Program program) {
            this.program = program;
        }

        boolean isDecompilable(Function function) {
            if (function == null || function.isThunk() || function.isExternal()) {
                return false;
            }
            try {
                return function.getBody() != null
                        && function.getBody().getNumAddresses() > 0;
            } catch (Exception exception) {
                return false;
            }
        }

        List<Function> decompilableFunctions() {
            List<Function> result = new ArrayList<Function>();
            FunctionIterator iterator = program.getFunctionManager().getFunctions(true);
            while (iterator.hasNext()) {
                Function function = iterator.next();
                if (isDecompilable(function)) {
                    result.add(function);
                }
            }
            return result;
        }

        long bodySize(Function function) {
            try {
                return function.getBody().getNumAddresses();
            } catch (Exception exception) {
                return 0L;
            }
        }
    }
}
