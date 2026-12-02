// Export bounded static observations from the two project-built classroom samples.
//@category Classroom

import com.google.gson.GsonBuilder;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.framework.Application;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class WorksheetEvidence extends HeadlessScript {
    private static final String[] FUNCTIONS = {"lab_sum", "lab_grade", "lab_valid_tag", "lab_evaluate"};
    private static final Set<String> TEXT = Set.of(
        "LAB7", "CLASSROOM INVALID", "CLASSROOM START", "CLASSROOM PRACTICE", "CLASSROOM READY",
        "CLASSROOM WORKSHEET score=%d grade=%s\n"
    );
    private static final int INSTRUCTION_CAP = 768;
    private static final int DECOMPILE_CHAR_CAP = 48_000;
    private static final int OUTPUT_CAP = 2 * 1024 * 1024;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 1 && args[0].equals("prepare")) {
            setAnalysisOption(currentProgram, "PDB Universal", "false");
            setAnalysisOption(currentProgram, "PDB MSDIA", "false");
            Map<String, String> analyzerOptions = getCurrentAnalysisOptionsAndValues(currentProgram);
            if (!"false".equalsIgnoreCase(analyzerOptions.get("PDB Universal"))
                    || !"false".equalsIgnoreCase(analyzerOptions.get("PDB MSDIA"))) {
                throw new IllegalStateException("WORKSHEET_PDB_POLICY");
            }
            println("WORKSHEET_PDB_DISABLED");
            println("WORKSHEET_PREPARE");
            return;
        }
        if (args.length != 3 || !args[0].equals("export")
                || !args[2].matches("[a-f0-9]{64}") || !args[2].equals(currentProgram.getExecutableSHA256())
                || analysisTimeoutOccurred()) {
            throw new IllegalArgumentException("WORKSHEET_UNVERIFIED_PROGRAM");
        }

        Map<String, Object> output = record(
            "binary_sha256", currentProgram.getExecutableSHA256(), "format", currentProgram.getExecutableFormat(),
            "ghidra_version", Application.getApplicationVersion(),
            "language", currentProgram.getLanguageID().toString(), "image_base", currentProgram.getImageBase().toString(),
            "function_count", currentProgram.getFunctionManager().getFunctionCount()
        );
        List<Map<String, Object>> functions = new ArrayList<>();
        DecompInterface decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("WORKSHEET_DECOMPILER_UNAVAILABLE");
            }
            for (String name : FUNCTIONS) {
                monitor.checkCancelled();
                functions.add(exportFunction(namedFunction(name), name, decompiler));
            }
        } finally {
            decompiler.dispose();
        }
        output.put("functions", functions);
        output.put("strings", exportStrings());
        byte[] payload = (new GsonBuilder().serializeNulls().setPrettyPrinting().disableHtmlEscaping().create().toJson(output) + "\n")
            .getBytes(StandardCharsets.UTF_8);
        if (payload.length > OUTPUT_CAP) {
            throw new IllegalStateException("WORKSHEET_OUTPUT_LIMIT");
        }
        Files.write(Path.of(args[1]), payload, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        println("WORKSHEET_EXPORT_COMPLETE");
    }

    private Function namedFunction(String name) {
        for (Symbol symbol : currentProgram.getSymbolTable().getGlobalSymbols(name)) {
            Function function = currentProgram.getFunctionManager().getFunctionAt(symbol.getAddress());
            if (function != null) {
                return function;
            }
        }
        throw new IllegalStateException("WORKSHEET_MISSING_EXPORT " + name);
    }

    private Function codeBody(Function exported) {
        Function node = exported;
        for (int step = 0; step < 4; step++) {
            if (node.isThunk()) {
                node = node.getThunkedFunction(true);
                if (node == null || node.isExternal()) {
                    break;
                }
                continue;
            }
            Instruction first = currentProgram.getListing().getInstructionAt(node.getEntryPoint());
            if (first != null && first.getLength() == node.getBody().getNumAddresses()
                    && first.getFlowType().isJump() && !first.getFlowType().isConditional()
                    && first.getFlows().length == 1) {
                node = currentProgram.getFunctionManager().getFunctionAt(first.getFlows()[0]);
                if (node == null || node.isExternal()) {
                    break;
                }
                continue;
            }
            return node;
        }
        throw new IllegalStateException("WORKSHEET_UNRESOLVED_EXPORT_BODY");
    }

    private Map<String, Object> exportFunction(Function exported, String sourceName, DecompInterface decompiler)
            throws Exception {
        Function function = codeBody(exported);
        Address entry = function.getEntryPoint();
        Address exportAddress = exported.getEntryPoint();
        Map<String, Object> result = record(
            "source_name", sourceName, "observed_name", function.getName(), "entry", entry.toString(),
            "export_address", exportAddress.toString(), "export_rva", exportAddress.subtract(currentProgram.getImageBase()),
            "export_symbol", exported.getName(), "export_symbol_source", exported.getSymbol().getSource().toString(),
            "rva", entry.subtract(currentProgram.getImageBase()), "symbol_source", function.getSymbol().getSource().toString(),
            "calling_convention", function.getCallingConventionName(),
            "return_type", function.getReturnType().getDisplayName()
        );
        List<Map<String, Object>> parameters = new ArrayList<>();
        for (var parameter : function.getParameters()) {
            parameters.add(record("name", parameter.getName(), "type", parameter.getDataType().getDisplayName(),
                "storage", parameter.getVariableStorage().toString()));
        }
        result.put("parameters", parameters);
        List<Map<String, Object>> ranges = new ArrayList<>();
        for (AddressRange range : function.getBody().getAddressRanges()) {
            ranges.add(record("start", range.getMinAddress().toString(), "end", range.getMaxAddress().toString()));
        }
        result.put("ranges", ranges);

        List<Map<String, Object>> listing = new ArrayList<>();
        List<Map<String, Object>> calls = new ArrayList<>();
        InstructionIterator instructions = currentProgram.getListing().getInstructions(function.getBody(), true);
        while (instructions.hasNext()) {
            monitor.checkCancelled();
            if (listing.size() >= INSTRUCTION_CAP) {
                throw new IllegalStateException("WORKSHEET_INSTRUCTION_LIMIT");
            }
            Instruction instruction = instructions.next();
            String address = instruction.getAddress().toString();
            listing.add(record("address", address, "instruction", instruction.toString(),
                "flow_type", instruction.getFlowType().toString()));
            if (instruction.getFlowType().isCall()) {
                for (Address target : instruction.getFlows()) {
                    Function callee = currentProgram.getFunctionManager().getFunctionAt(target);
                    calls.add(record("address", address, "target", target.toString(),
                        "name", callee == null ? null : callee.getName()));
                }
            }
        }
        result.put("instructions", listing);
        result.put("calls", calls);
        result.put("cfg", exportBlocks(function));

        DecompileResults decompiled = decompiler.decompileFunction(function, 30, monitor);
        if (!decompiled.decompileCompleted() || decompiled.getDecompiledFunction() == null) {
            throw new IllegalStateException("WORKSHEET_DECOMPILE_INCOMPLETE " + sourceName);
        }
        String pseudocode = decompiled.getDecompiledFunction().getC();
        if (pseudocode.length() > DECOMPILE_CHAR_CAP) {
            throw new IllegalStateException("WORKSHEET_DECOMPILE_LIMIT");
        }
        result.put("decompiler", record("status", "complete", "c", pseudocode));
        return result;
    }

    private Map<String, Object> exportBlocks(Function function) throws Exception {
        BasicBlockModel model = new BasicBlockModel(currentProgram);
        CodeBlockIterator blocks = model.getCodeBlocksContaining(function.getBody(), monitor);
        List<Map<String, Object>> nodes = new ArrayList<>();
        List<Map<String, Object>> edges = new ArrayList<>();
        Set<String> nodeIds = new LinkedHashSet<>();
        while (blocks.hasNext()) {
            CodeBlock block = blocks.next();
            String id = block.getFirstStartAddress().toString();
            nodeIds.add(id);
            Instruction end = currentProgram.getListing().getInstructionContaining(block.getMaxAddress());
            nodes.add(record("id", id, "start", block.getMinAddress().toString(), "end", block.getMaxAddress().toString(),
                "terminal", end != null && end.getFlowType().isTerminal()));
            CodeBlockReferenceIterator destinations = block.getDestinations(monitor);
            while (destinations.hasNext()) {
                CodeBlockReference branch = destinations.next();
                if (branch.getFlowType().isCall()) {
                    continue;
                }
                edges.add(record("from", id, "to", branch.getDestinationAddress().toString(),
                    "referent", branch.getReferent().toString(),
                    "conditional", branch.getFlowType().isConditional(),
                    "flow_type", branch.getFlowType().toString()));
            }
        }
        for (Map<String, Object> edge : edges) {
            edge.put("internal", nodeIds.contains(edge.get("to")));
        }
        return record("nodes", nodes, "edges", edges);
    }

    private List<Map<String, Object>> exportStrings() throws Exception {
        List<Map<String, Object>> result = new ArrayList<>();
        DataIterator data = currentProgram.getListing().getDefinedData(true);
        while (data.hasNext()) {
            monitor.checkCancelled();
            Data item = data.next();
            Object value = item.getValue();
            if (!(value instanceof String text) || !TEXT.contains(text)) {
                continue;
            }
            List<String> references = new ArrayList<>();
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(item.getAddress());
            while (refs.hasNext()) {
                Reference ref = refs.next();
                if (references.size() >= 32) {
                    throw new IllegalStateException("WORKSHEET_STRING_REFERENCE_LIMIT");
                }
                references.add(ref.getFromAddress().toString());
            }
            result.add(record("address", item.getAddress().toString(), "text", text, "references", references));
        }
        return result;
    }

    private static Map<String, Object> record(Object... pairs) {
        Map<String, Object> result = new LinkedHashMap<>();
        for (int index = 0; index < pairs.length; index += 2) {
            result.put((String) pairs[index], pairs[index + 1]);
        }
        return result;
    }
}
