"""
Comprehensive tool implementations for pyghidra-mcp.
"""

import functools
import logging
import re
import typing

from ghidrecomp.callgraph import gen_callgraph
from jpype import JByte

from pyghidra_mcp.models import (
    BasicBlockInfo,
    BasicBlocksResult,
    BookmarkInfo,
    BookmarkListResult,
    ByteSearchMatch,
    ByteSearchResult,
    BytesReadResult,
    CallGraphDirection,
    CallGraphDisplayType,
    CallGraphResult,
    CodeSearchResult,
    CodeSearchResults,
    CommentType,
    CrossReferenceInfo,
    DataTypeFieldInfo,
    DataTypeInfo,
    DataTypeListItem,
    DataTypeListResult,
    DecompiledFunction,
    EnumValueInfo,
    ExportInfo,
    FunctionInfo,
    FunctionListItem,
    FunctionListResult,
    ImportInfo,
    MutationResult,
    ParameterInfo,
    PatchInstructionResult,
    SearchMode,
    SegmentInfo,
    SegmentListResult,
    StringInfo,
    StringSearchResult,
    SymbolInfo,
    WriteBytesResult,
)

if typing.TYPE_CHECKING:
    from ghidra.app.decompiler import DecompileResults
    from ghidra.program.model.listing import Function
    from ghidra.program.model.symbol import Symbol

    from .context import ProgramInfo

logger = logging.getLogger(__name__)


def handle_exceptions(func):
    """Decorator to handle exceptions in tool methods"""

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            logger.error(f"Error in {func.__name__}: {e!s}")
            raise

    return wrapper


class GhidraTools:
    """Comprehensive tool handler for Ghidra MCP tools"""

    def __init__(self, program_info: "ProgramInfo"):
        """Initialize with a Ghidra ProgramInfo object"""
        self.program_info = program_info
        self.program = program_info.program
        self.decompiler = program_info.decompiler

    def _get_filename(self, func: "Function"):
        max_path_len = 50
        return f"{func.getSymbol().getName(True)[:max_path_len]}-{func.entryPoint}"

    @handle_exceptions
    def find_function(
        self,
        name_or_address: str,
        include_externals: bool = True,
    ) -> "Function":
        """
        Resolve a function by name or address.
        - If name_or_address is an address, return the function at that entry point.
        - If it's a name, return exact match if unique.
        - If multiple exact matches, raise with suggestions (signature + entry point).
        - If none, raise with 'Did you mean...' suggestions from partial matches.
        """
        af = self.program.getAddressFactory()
        fm = self.program.getFunctionManager()

        # Try interpreting as an address
        try:
            addr = af.getAddress(name_or_address)
            if addr:
                func = fm.getFunctionAt(addr)
                if func:
                    return func
        except Exception:
            pass  # Not an address, continue with name search

        # Name-based search
        functions = self.get_all_functions(include_externals=include_externals)
        exact_matches = [
            f for f in functions if name_or_address.lower() == f.getSymbol().getName(True).lower()
        ]

        if len(exact_matches) == 1:
            return exact_matches[0]
        elif len(exact_matches) > 1:
            suggestions = [
                f"{f.getSymbol().getName(True)}({f.getSignature()}) @ {f.getEntryPoint()}"
                for f in exact_matches
            ]
            raise ValueError(
                f"Ambiguous match for '{name_or_address}'. Did you mean one of these: "
                + ", ".join(suggestions)
            )

        # No exact matches → suggest partials
        partial_matches = [
            f for f in functions if name_or_address.lower() in f.getSymbol().getName(True).lower()
        ]
        if partial_matches:
            suggestions = [
                f"{f.getSymbol().getName(True)} @ {f.getEntryPoint()}" for f in partial_matches
            ]
            raise ValueError(
                f"Function '{name_or_address}' not found. Did you mean one of these: "
                + ", ".join(suggestions)
            )

        raise ValueError(f"Function or symbol '{name_or_address}' not found.")

    def _lookup_symbols(
        self,
        name_or_address: str,
        *,
        exact: bool = True,
        partial: bool = False,
        dynamic: bool = False,
    ) -> list["Symbol"]:
        """
        Resolve symbols by name or address.
        Returns a single flat list of unique Symbol objects.
        Search modes (exact, partial, dynamic) are optional and only applied if enabled.
        """
        st = self.program.getSymbolTable()
        af = self.program.getAddressFactory()

        # Try interpreting as an address first
        try:
            addr = af.getAddress(name_or_address)
            if addr:
                addr_symbols = st.getSymbols(addr)
                if addr_symbols:
                    return list(addr_symbols)
        except Exception:
            pass  # Not an address, fall back to name search

        name_lc = name_or_address.lower()
        matches: set[Symbol] = set()

        # Base symbol set (externals only once)
        base_symbols = self.get_all_symbols(include_externals=True)

        # Exact match
        if exact:
            matches.update(s for s in base_symbols if name_lc == s.getName(True).lower())

        # Partial match
        if partial:
            matches.update(s for s in base_symbols if name_lc in s.getName(True).lower())

        # Dynamic match (requires second scan)
        if dynamic:
            dyn_symbols = self.get_all_symbols(include_externals=True, include_dynamic=True)
            matches.update(s for s in dyn_symbols if name_lc in s.getName(True).lower())

        return list(matches)

    @handle_exceptions
    def find_symbols(self, name_or_address: str) -> list["Symbol"]:
        """
        Return all symbols that match name_or_address (exact or partial).
        Never raises; returns empty list if none.
        """
        return self._lookup_symbols(name_or_address, exact=True, partial=True)

    @handle_exceptions
    def find_symbol(self, name_or_address: str) -> "Symbol":
        """
        Resolve a single symbol by name or address.
        Raises if ambiguous or not found.
        """
        matches = self._lookup_symbols(name_or_address, exact=True, partial=True)

        if len(matches) == 1:
            return matches[0]
        elif len(matches) > 1:
            suggestions = [f"{s.getName(True)} @ {s.getAddress()}" for s in matches]
            raise ValueError(
                f"Ambiguous match for '{name_or_address}'. Did you mean one of these: "
                + ", ".join(suggestions)
            )
        else:
            raise ValueError(f"Symbol '{name_or_address}' not found.")

    @handle_exceptions
    def decompile_function_by_name_or_addr(
        self, name_or_address: str, timeout: int = 0
    ) -> DecompiledFunction:
        """Finds and decompiles a function in a specified binary and returns its pseudo-C code."""

        func = self.find_function(name_or_address)
        return self.decompile_function(func)

    def decompile_function(self, func: "Function", timeout: int = 0) -> DecompiledFunction:
        """Decompiles a function in a specified binary and returns its pseudo-C code."""
        from ghidra.util.task import ConsoleTaskMonitor

        monitor = ConsoleTaskMonitor()
        result: DecompileResults = self.decompiler.decompileFunction(func, timeout, monitor)
        if "" == result.getErrorMessage():
            code = result.decompiledFunction.getC()
            sig = result.decompiledFunction.getSignature()
        else:
            code = result.getErrorMessage()
            sig = None
        return DecompiledFunction(name=self._get_filename(func), code=code, signature=sig)

    @handle_exceptions
    def get_all_functions(self, include_externals=False) -> list["Function"]:
        """
        Gets all functions within a binary.
        Returns a python list that doesn't need to be re-intialized
        """

        funcs = set()
        fm = self.program.getFunctionManager()
        functions = fm.getFunctions(True)
        for func in functions:
            func: Function
            if not include_externals and func.isExternal():
                continue
            if not include_externals and func.thunk:
                continue
            funcs.add(func)
        return list(funcs)

    @handle_exceptions
    def get_all_symbols(
        self, include_externals: bool = False, include_dynamic=False
    ) -> list["Symbol"]:
        """
        Gets all symbols within a binary.
        Returns a python list that doesn't need to be re-initialized.
        """

        symbols = set()
        from ghidra.program.model.symbol import SymbolTable

        st: SymbolTable = self.program.getSymbolTable()
        all_symbols = st.getAllSymbols(include_dynamic)

        for sym in all_symbols:
            sym: Symbol
            if not include_externals and sym.isExternal():
                continue
            symbols.add(sym)

        return list(symbols)

    @handle_exceptions
    def get_all_strings(self) -> list[StringInfo]:
        """Gets all defined strings for a binary"""
        try:
            from ghidra.program.util import DefinedStringIterator  # type: ignore

            data_iterator = DefinedStringIterator.forProgram(self.program)
        except ImportError:
            # Support Ghidra 11.3.2
            from ghidra.program.util import DefinedDataIterator

            data_iterator = DefinedDataIterator.definedStrings(self.program)

        strings = []
        for data in data_iterator:
            try:
                string_value = data.getValue()
                strings.append(StringInfo(value=str(string_value), address=str(data.getAddress())))
            except Exception as e:
                logger.debug(f"Could not get string value from data at {data.getAddress()}: {e}")

        return strings

    @handle_exceptions
    def search_symbols_by_name(
        self, query: str, offset: int = 0, limit: int = 100
    ) -> list[SymbolInfo]:
        """Searches for symbols within a binary by name."""

        if not query:
            raise ValueError("Query string is required")

        symbols_info = []
        symbols = self.find_symbols(query)
        rm = self.program.getReferenceManager()

        # Search for symbols containing the query string
        for symbol in symbols:
            if query.lower() in symbol.getName(True).lower():
                ref_count = len(list(rm.getReferencesTo(symbol.getAddress())))
                symbols_info.append(
                    SymbolInfo(
                        name=symbol.name,
                        address=str(symbol.getAddress()),
                        type=str(symbol.getSymbolType()),
                        namespace=str(symbol.getParentNamespace()),
                        source=str(symbol.getSource()),
                        refcount=ref_count,
                        external=symbol.isExternal(),
                    )
                )
        return symbols_info[offset : limit + offset]

    @handle_exceptions
    def list_exports(
        self, query: str | None = None, offset: int = 0, limit: int = 25
    ) -> list[ExportInfo]:
        """Lists all exported functions and symbols from a specified binary."""
        exports = []
        symbols = self.program.getSymbolTable().getAllSymbols(True)
        for symbol in symbols:
            if symbol.isExternalEntryPoint():
                if query and not re.search(query, symbol.getName(), re.IGNORECASE):
                    continue
                exports.append(ExportInfo(name=symbol.getName(), address=str(symbol.getAddress())))
        return exports[offset : limit + offset]

    @handle_exceptions
    def list_imports(
        self, query: str | None = None, offset: int = 0, limit: int = 25
    ) -> list[ImportInfo]:
        """Lists all imported functions and symbols for a specified binary."""
        imports = []
        symbols = self.program.getSymbolTable().getExternalSymbols()
        for symbol in symbols:
            if query and not re.search(query, symbol.getName(), re.IGNORECASE):
                continue
            imports.append(
                ImportInfo(name=symbol.getName(), library=str(symbol.getParentNamespace()))
            )
        return imports[offset : limit + offset]

    @handle_exceptions
    def list_cross_references(self, name_or_address: str) -> list[CrossReferenceInfo]:
        """Finds and lists all cross-references (x-refs) to a given function, symbol,
        or address within a binary.
        """
        # Use the unified resolver
        sym: Symbol = self.find_symbol(name_or_address)
        addr = sym.getAddress()

        cross_references: list[CrossReferenceInfo] = []
        rm = self.program.getReferenceManager()
        references = rm.getReferencesTo(addr)

        for ref in references:
            from_func = self.program.getFunctionManager().getFunctionContaining(
                ref.getFromAddress()
            )
            cross_references.append(
                CrossReferenceInfo(
                    function_name=from_func.getName() if from_func else None,
                    from_address=str(ref.getFromAddress()),
                    to_address=str(ref.getToAddress()),
                    type=str(ref.getReferenceType()),
                )
            )
        return cross_references

    def _search_code_literal(
        self,
        literal_results: typing.Any,
        limit: int,
        offset: int,
        include_full_code: bool,
        preview_length: int,
    ) -> list[CodeSearchResult]:
        search_results: list[CodeSearchResult] = []
        if literal_results and literal_results.get("documents"):
            # Apply offset and limit
            docs = literal_results["documents"] or []
            metadatas = literal_results["metadatas"] or []

            # Paginate
            start_idx = offset
            end_idx = offset + limit
            paginated_docs = docs[start_idx:end_idx]
            paginated_meta = metadatas[start_idx:end_idx] if metadatas else []

            for i, doc in enumerate(paginated_docs):
                metadata = paginated_meta[i] if i < len(paginated_meta) else {}
                code = doc
                preview = None

                if not include_full_code:
                    preview = code[:preview_length] + "..." if len(code) > preview_length else code
                    code = preview

                search_results.append(
                    CodeSearchResult(
                        function_name=str(
                            metadata.get("function_name", "unknown")
                            if isinstance(metadata, dict)
                            else "unknown"
                        ),
                        code=code,
                        similarity=1.0,  # Exact match
                        search_mode=SearchMode.LITERAL,
                        preview=preview,
                    )
                )
        return search_results

    def _search_code_semantic(
        self,
        query: str,
        limit: int,
        offset: int,
        similarity_threshold: float,
        include_full_code: bool,
        preview_length: int,
        total_functions: int,  # Added total_functions to correctly calculate semantic_total
    ) -> tuple[list[CodeSearchResult], int]:  # Changed return type to int for semantic_total
        assert self.program_info.code_collection is not None
        search_results: list[CodeSearchResult] = []
        # Semantic search
        results = self.program_info.code_collection.query(
            query_texts=[query],
            n_results=limit + offset,
        )

        docs_list = results.get("documents") if results else None
        semantic_total = total_functions  # Initialize semantic_total here

        if results and docs_list and len(docs_list) > 0 and docs_list[0]:
            # Apply offset
            docs = docs_list[0][offset:]
            metadatas_list = results.get("metadatas")
            distances_list = results.get("distances")
            metadatas = (
                metadatas_list[0][offset:] if metadatas_list and len(metadatas_list) > 0 else []
            )
            distances = (
                distances_list[0][offset:] if distances_list and len(distances_list) > 0 else []
            )

            for i, doc in enumerate(docs):
                metadata = metadatas[i] if i < len(metadatas) else {}
                distance = distances[i] if i < len(distances) else 0
                # ChromaDB uses L2 distance by default (0 = identical, can be > 1)
                # Normalize to 0-1 range where 1 = identical
                similarity = 1 / (1 + distance)

                # Skip results below similarity threshold
                if similarity < similarity_threshold:
                    continue

                code = doc
                preview = None

                if not include_full_code:
                    preview = code[:preview_length] + "..." if len(code) > preview_length else code
                    code = preview

                search_results.append(
                    CodeSearchResult(
                        function_name=str(
                            metadata.get("function_name", "unknown")
                            if isinstance(metadata, dict)
                            else "unknown"
                        ),
                        code=code,
                        similarity=similarity,
                        search_mode=SearchMode.SEMANTIC,
                        preview=preview,
                    )
                )

            # Refine semantic_total
            # If we got fewer results than requested limit (after filtering),
            # providing we fetched enough (n_results was limit+offset)
            # and we processed strictly what we asked for.
            # Actually, if the RAW result count was less than n_results, we know we exhausted
            # the DB.
            # If valid_results_count < limit, we *might* have exhausted matches above threshold
            # in this batch.
            # A better heuristic: if result count < limit, we found everything.
            if len(search_results) < limit:
                # This is only accurate if we assume we found "the end".
                # However, since we queried limit + offset, if we got less than limit (and we
                # started at offset),
                # it implies we are at the tail.
                semantic_total = offset + len(search_results)

        return search_results, semantic_total

    @handle_exceptions
    def search_code(
        self,
        query: str,
        limit: int = 10,
        offset: int = 0,
        search_mode: SearchMode = SearchMode.SEMANTIC,
        include_full_code: bool = True,
        preview_length: int = 500,
        similarity_threshold: float = 0.0,
    ) -> CodeSearchResults:
        """
        Searches the code in the binary for a given query.

        Supports semantic (vector similarity) and literal (exact match) modes.
        Always returns dual-mode counts to help LLM decide on mode switching.

        Args:
            similarity_threshold: Minimum similarity score (0.0-1.0) for semantic results.
                                  Results below this threshold are filtered out.
        """
        if not self.program_info.code_collection:
            raise ValueError(
                "Code indexing is not complete for this binary. Please try again later."
            )

        # ALWAYS get literal count (reuse for literal mode search)
        literal_results = self.program_info.code_collection.get(where_document={"$contains": query})
        literal_total = (
            len(literal_results["ids"]) if literal_results and literal_results.get("ids") else 0
        )

        # Total functions in collection (absolute total)
        total_functions = self.program_info.code_collection.count()

        # Default semantic total to "available" (filtered by limit)
        # If we filter and get FEWER than requested, we effectively found "all" above threshold
        # in this range.
        # But we don't know beyond the limit.
        # So we default to total_functions as "estimated matches" if we hit the limit.
        semantic_total = total_functions

        search_results: list[CodeSearchResult] = []

        if search_mode == SearchMode.LITERAL:
            search_results = self._search_code_literal(
                literal_results, limit, offset, include_full_code, preview_length
            )
        else:
            search_results, estimated_total = self._search_code_semantic(
                query,
                limit,
                offset,
                similarity_threshold,
                include_full_code,
                preview_length,
                total_functions,
            )
            if estimated_total is not None:
                semantic_total = estimated_total

        return CodeSearchResults(
            results=search_results,
            query=query,
            search_mode=search_mode,
            returned_count=len(search_results),
            offset=offset,
            limit=limit,
            literal_total=literal_total,
            semantic_total=semantic_total,
            total_functions=total_functions,
        )

    @handle_exceptions
    def search_strings(self, query: str, limit: int = 100) -> list[StringSearchResult]:
        """Searches for strings within a binary."""

        if not self.program_info.strings_collection:
            raise ValueError(
                "String indexing is not complete for this binary. Please try again later."
            )

        search_results = []
        results = self.program_info.strings_collection.get(
            where_document={"$contains": query}, limit=limit
        )
        if results and results["documents"]:
            for i, doc in enumerate(results["documents"]):
                metadata = results["metadatas"][i]  # type: ignore
                search_results.append(
                    StringSearchResult(
                        value=doc,
                        address=str(metadata["address"]),
                        similarity=1,
                    )
                )
            limit -= len(results["documents"])

        results = self.program_info.strings_collection.query(query_texts=[query], n_results=limit)
        if results and results["documents"]:
            for i, doc in enumerate(results["documents"][0]):
                metadata = results["metadatas"][0][i]  # type: ignore
                distance = results["distances"][0][i]  # type: ignore
                search_results.append(
                    StringSearchResult(
                        value=doc,
                        address=str(metadata["address"]),
                        similarity=1 - distance,
                    )
                )

        return search_results

    @handle_exceptions
    def read_bytes(self, address: str, size: int = 32) -> BytesReadResult:
        """Reads raw bytes from memory at a specified address."""
        # Maximum size limit to prevent excessive memory reads
        max_read_size = 8192

        if size <= 0:
            raise ValueError("size must be > 0")

        if size > max_read_size:
            raise ValueError(f"Size {size} exceeds maximum {max_read_size}")

        # Get address factory and parse address
        af = self.program.getAddressFactory()

        try:
            # Handle common hex address formats
            addr_str = address
            if address.lower().startswith("0x"):
                addr_str = address[2:]

            addr = af.getAddress(addr_str)
            if addr is None:
                raise ValueError(f"Invalid address: {address}")
        except Exception as e:
            raise ValueError(f"Invalid address format '{address}': {e}") from e

        # Check if address is in valid memory
        mem = self.program.getMemory()
        if not mem.contains(addr):
            raise ValueError(f"Address {address} is not in mapped memory")

        # Use JPype to handle byte arrays properly for PyGhidra
        # Create Java byte array - JPype's runtime magic confuses static type checkers
        buf = JByte[size]  # type: ignore[reportInvalidTypeArguments]
        n = mem.getBytes(addr, buf)

        # Convert Java signed bytes (-128 to 127) to Python unsigned (0 to 255)
        if n > 0:
            data = bytes([b & 0xFF for b in buf[:n]])  # type: ignore[reportGeneralTypeIssues]
        else:
            data = b""

        return BytesReadResult(
            address=str(addr),
            size=len(data),
            data=data.hex(),
        )

    @handle_exceptions
    def gen_callgraph(
        self,
        function_name_or_address: str,
        cg_direction: CallGraphDirection = CallGraphDirection.CALLING,
        cg_display_type: CallGraphDisplayType = CallGraphDisplayType.FLOW,
        include_refs: bool = True,
        max_depth: int | None = None,
        max_run_time: int = 60,
        condense_threshold: int = 50,
        top_layers: int = 5,
        bottom_layers: int = 5,
    ) -> CallGraphResult:
        """Generates a call graph for a specified function."""

        cg_func = self.find_function(function_name_or_address)
        mermaid_url: str = ""

        # Call the ghidrecomp function
        name, direction, _, graphs_data = gen_callgraph(
            func=cg_func,
            max_display_depth=max_depth,
            direction=cg_direction.value,
            max_run_time=max_run_time,
            name=cg_func.getSymbol().getName(True),
            include_refs=include_refs,
            condense_threshold=condense_threshold,
            top_layers=top_layers,
            bottom_layers=bottom_layers,
            wrap_mermaid=False,
        )

        selected_graph_content = ""
        for graph_type, graph_content in graphs_data:
            if CallGraphDisplayType(graph_type) == cg_display_type:
                selected_graph_content = graph_content
                break

        if not selected_graph_content:
            raise ValueError(
                f"Cg display type {cg_display_type.value} not found for function {cg_func}."
            )

        for graph_type, graph_content in graphs_data:
            if graph_type == "mermaid_url":
                mermaid_url = graph_content.split("\n")[0]
                break

        return CallGraphResult(
            function_name=name,
            direction=CallGraphDirection(direction),
            display_type=cg_display_type,
            graph=selected_graph_content,
            mermaid_url=mermaid_url,
        )

    # -----------------------------------------------------------------------
    # Tier 1a — Read tools (no transactions)
    # -----------------------------------------------------------------------

    @handle_exceptions
    def list_functions(
        self,
        query: str | None = None,
        match_mode: str = "substring",
        offset: int = 0,
        limit: int = 100,
        include_thunks: bool = False,
        include_externals: bool = False,
    ) -> FunctionListResult:
        """List functions with optional filtering and pagination.

        Args:
            query: Filter string (name substring, wildcard with *, or regex).
            match_mode: One of 'substring', 'wildcard', 'regex'.
            offset: Number of results to skip.
            limit: Maximum results to return.
            include_thunks: Include thunk functions.
            include_externals: Include external functions.
        """
        fm = self.program.getFunctionManager()
        functions = fm.getFunctions(True)

        compiled_re = None
        if query:
            if match_mode == "wildcard":
                pattern = re.escape(query).replace(r"\*", ".*").replace(r"\?", ".")
                compiled_re = re.compile(pattern, re.IGNORECASE)
            elif match_mode == "regex":
                compiled_re = re.compile(query, re.IGNORECASE)
            # substring handled inline

        results: list[FunctionListItem] = []
        total = 0
        for func in functions:
            if not include_externals and func.isExternal():
                continue
            if not include_thunks and func.isThunk():
                continue

            name = func.getSymbol().getName(True)
            if query:
                if compiled_re:
                    if not compiled_re.search(name):
                        continue
                else:
                    if query.lower() not in name.lower():
                        continue

            if total >= offset and len(results) < limit:
                body = func.getBody()
                size = int(body.getNumAddresses()) if body else 0
                results.append(
                    FunctionListItem(
                        name=name,
                        address=str(func.getEntryPoint()),
                        size=size,
                    )
                )
            total += 1

        return FunctionListResult(
            functions=results, total=total, offset=offset, limit=limit
        )

    @handle_exceptions
    def get_function_info(self, name_or_address: str) -> FunctionInfo:
        """Return detailed information about a single function."""
        func = self.find_function(name_or_address)

        params = []
        for p in func.getParameters():
            params.append(
                ParameterInfo(
                    name=p.getName(),
                    data_type=str(p.getDataType()),
                    ordinal=int(p.getOrdinal()),
                    storage=str(p.getVariableStorage()),
                )
            )

        # Caller / callee counts
        caller_count = len(set(func.getCallingFunctions(None)))
        callee_count = len(set(func.getCalledFunctions(None)))

        body = func.getBody()
        size = int(body.getNumAddresses()) if body else 0

        return FunctionInfo(
            name=func.getSymbol().getName(True),
            entry_address=str(func.getEntryPoint()),
            size=size,
            signature=str(func.getSignature()),
            calling_convention=str(func.getCallingConventionName()) if func.getCallingConventionName() else None,
            return_type=str(func.getReturnType()),
            parameters=params,
            is_thunk=bool(func.isThunk()),
            is_external=bool(func.isExternal()),
            caller_count=caller_count,
            callee_count=callee_count,
            namespace=str(func.getParentNamespace()),
        )

    @handle_exceptions
    def search_bytes(
        self,
        hex_pattern: str,
        max_results: int = 100,
        address_range_start: str | None = None,
        address_range_end: str | None = None,
    ) -> ByteSearchResult:
        """Search for a hex byte pattern with optional ?? wildcards.

        Args:
            hex_pattern: Hex string, e.g. "48 89 5c ?? 08" or "488B05".
            max_results: Maximum number of matches to return.
            address_range_start: Optional start address to limit search.
            address_range_end: Optional end address to limit search.
        """
        # Normalize: remove spaces, uppercase
        clean = hex_pattern.replace(" ", "").upper()
        if len(clean) % 2 != 0:
            raise ValueError("Hex pattern must have even number of hex characters.")

        # Build byte array and mask array
        search_bytes = []
        mask_bytes = []
        for i in range(0, len(clean), 2):
            pair = clean[i : i + 2]
            if pair == "??" or pair == "..":
                search_bytes.append(0)
                mask_bytes.append(0)  # 0 = don't care
            else:
                search_bytes.append(int(pair, 16))
                mask_bytes.append(0xFF)  # must match

        from jpype import JByte

        j_bytes = JByte[len(search_bytes)]  # type: ignore
        j_mask = JByte[len(mask_bytes)]  # type: ignore
        for i, (b, m) in enumerate(zip(search_bytes, mask_bytes)):
            j_bytes[i] = JByte(b if b < 128 else b - 256)  # type: ignore
            j_mask[i] = JByte(m if m < 128 else m - 256)  # type: ignore

        mem = self.program.getMemory()
        af = self.program.getAddressFactory()

        # Determine search range
        if address_range_start:
            start_addr = af.getAddress(address_range_start.replace("0x", ""))
        else:
            start_addr = mem.getMinAddress()

        if address_range_end:
            end_addr = af.getAddress(address_range_end.replace("0x", ""))
        else:
            end_addr = mem.getMaxAddress()

        from ghidra.util.task import ConsoleTaskMonitor
        monitor = ConsoleTaskMonitor()

        matches: list[ByteSearchMatch] = []
        truncated = False
        addr = mem.findBytes(start_addr, end_addr, j_bytes, j_mask, True, monitor)
        while addr is not None:
            if len(matches) < max_results:
                matches.append(ByteSearchMatch(address=str(addr)))
            else:
                # We found at least one more beyond the limit
                truncated = True
                break
            # Search from next byte
            next_addr = addr.add(1)
            if next_addr.compareTo(end_addr) > 0:
                break
            addr = mem.findBytes(next_addr, end_addr, j_bytes, j_mask, True, monitor)

        return ByteSearchResult(
            pattern=hex_pattern, matches=matches, total=len(matches),
            truncated=truncated,
        )

    @handle_exceptions
    def get_basic_blocks(self, name_or_address: str) -> BasicBlocksResult:
        """Return CFG basic blocks for a function."""
        from ghidra.program.model.block import BasicBlockModel
        from ghidra.util.task import ConsoleTaskMonitor

        func = self.find_function(name_or_address)
        monitor = ConsoleTaskMonitor()
        bbm = BasicBlockModel(self.program)
        body = func.getBody()

        blocks: list[BasicBlockInfo] = []
        block_iter = bbm.getCodeBlocksContaining(body, monitor)
        while block_iter.hasNext():
            block = block_iter.next()
            start = str(block.getMinAddress())
            end = str(block.getMaxAddress())
            size = int(block.getNumAddresses())

            succs = []
            succ_iter = block.getDestinations(monitor)
            while succ_iter.hasNext():
                ref = succ_iter.next()
                dest = ref.getDestinationBlock()
                if dest is not None:
                    succs.append(str(dest.getMinAddress()))

            preds = []
            pred_iter = block.getSources(monitor)
            while pred_iter.hasNext():
                ref = pred_iter.next()
                src = ref.getSourceBlock()
                if src is not None:
                    preds.append(str(src.getMinAddress()))

            blocks.append(
                BasicBlockInfo(
                    start=start,
                    end=end,
                    size=size,
                    successors=succs,
                    predecessors=preds,
                )
            )

        return BasicBlocksResult(
            function_name=func.getSymbol().getName(True),
            entry_address=str(func.getEntryPoint()),
            blocks=blocks,
            total_blocks=len(blocks),
        )

    @handle_exceptions
    def list_segments(self) -> SegmentListResult:
        """Return the memory map (segments/blocks)."""
        mem = self.program.getMemory()
        segments: list[SegmentInfo] = []
        for block in mem.getBlocks():
            segments.append(
                SegmentInfo(
                    name=block.getName(),
                    start=str(block.getStart()),
                    end=str(block.getEnd()),
                    size=int(block.getSize()),
                    read=bool(block.isRead()),
                    write=bool(block.isWrite()),
                    execute=bool(block.isExecute()),
                    initialized=bool(block.isInitialized()),
                )
            )
        return SegmentListResult(segments=segments)

    @handle_exceptions
    def list_data_types(
        self,
        query: str | None = None,
        category: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> DataTypeListResult:
        """List data types, filtered by name and/or category."""
        dtm = self.program.getDataTypeManager()
        all_types = dtm.getAllDataTypes()

        results: list[DataTypeListItem] = []
        total = 0
        for dt in all_types:
            name = dt.getName()
            cat_path = str(dt.getCategoryPath()) if dt.getCategoryPath() else "/"

            if query and query.lower() not in name.lower():
                continue
            if category and category.lower() not in cat_path.lower():
                continue

            if total >= offset and len(results) < limit:
                kind = type(dt).__name__.replace("DataType", "").replace("DB", "")
                results.append(
                    DataTypeListItem(
                        name=name,
                        category=cat_path,
                        kind=kind,
                        size=int(dt.getLength()) if dt.getLength() >= 0 else -1,
                    )
                )
            total += 1

        return DataTypeListResult(data_types=results, total=total)

    def _resolve_data_type(self, type_name: str):
        """Resolve a data type by name using 3-step lookup: exact, by path, search."""
        dtm = self.program.getDataTypeManager()

        # 1. Try as category path
        from ghidra.program.model.data import DataTypePath
        try:
            dt = dtm.getDataType(DataTypePath(type_name))
            if dt is not None:
                return dt
        except Exception:
            pass

        # 2. Search all data types by name
        matches = []
        for dt in dtm.getAllDataTypes():
            if dt.getName() == type_name:
                matches.append(dt)
            elif dt.getName().lower() == type_name.lower():
                matches.append(dt)

        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            # Prefer exact case match
            exact = [m for m in matches if m.getName() == type_name]
            if len(exact) == 1:
                return exact[0]
            return matches[0]

        # 3. Try parsing as a C type
        from ghidra.app.util.cparser import CParser
        try:
            parser = CParser(dtm)
            dt = parser.parse(type_name + ";")
            if dt is not None:
                return dt
        except Exception:
            pass

        raise ValueError(f"Data type '{type_name}' not found.")

    @handle_exceptions
    def get_data_type(self, type_name: str) -> DataTypeInfo:
        """Get detailed info about a specific data type."""
        from ghidra.program.model.data import (
            Composite,
            Enum,
            TypeDef,
        )

        dt = self._resolve_data_type(type_name)
        kind = type(dt).__name__.replace("DataType", "").replace("DB", "")

        fields = None
        enum_values = None
        typedef_base = None

        if isinstance(dt, Composite):
            fields = []
            for i in range(dt.getNumComponents()):
                comp = dt.getComponent(i)
                fields.append(
                    DataTypeFieldInfo(
                        name=comp.getFieldName(),
                        data_type=str(comp.getDataType()),
                        offset=int(comp.getOffset()),
                        size=int(comp.getLength()),
                        comment=comp.getComment(),
                    )
                )
        elif isinstance(dt, Enum):
            enum_values = []
            for name in dt.getNames():
                enum_values.append(
                    EnumValueInfo(name=name, value=int(dt.getValue(name)))
                )
        elif isinstance(dt, TypeDef):
            typedef_base = str(dt.getBaseDataType())

        return DataTypeInfo(
            name=dt.getName(),
            category=str(dt.getCategoryPath()) if dt.getCategoryPath() else "/",
            kind=kind,
            size=int(dt.getLength()) if dt.getLength() >= 0 else -1,
            description=dt.getDescription() if dt.getDescription() else None,
            fields=fields,
            enum_values=enum_values,
            typedef_base=typedef_base,
        )

    @handle_exceptions
    def list_bookmarks(
        self,
        bookmark_type: str | None = None,
        offset: int = 0,
        limit: int = 100,
    ) -> BookmarkListResult:
        """List bookmarks, optionally filtered by type."""
        bm = self.program.getBookmarkManager()

        if bookmark_type:
            bookmarks_iter = bm.getBookmarksIterator(bookmark_type)
        else:
            bookmarks_iter = bm.getBookmarksIterator()

        bookmarks: list[BookmarkInfo] = []
        total = 0
        for bookmark in bookmarks_iter:
            if total >= offset and len(bookmarks) < limit:
                bookmarks.append(
                    BookmarkInfo(
                        address=str(bookmark.getAddress()),
                        type=bookmark.getTypeString(),
                        category=bookmark.getCategory() or "",
                        comment=bookmark.getComment() or "",
                    )
                )
            total += 1

        return BookmarkListResult(bookmarks=bookmarks, total=total)

    @handle_exceptions
    def add_bookmark(
        self,
        address: str,
        bookmark_type: str = "Note",
        category: str = "",
        comment: str = "",
    ) -> MutationResult:
        """Add a bookmark at an address."""
        af = self.program.getAddressFactory()
        addr = af.getAddress(address.replace("0x", ""))
        if addr is None:
            raise ValueError(f"Invalid address: {address}")

        bm = self.program.getBookmarkManager()
        tid = self.program.startTransaction("Add bookmark")
        try:
            bm.setBookmark(addr, bookmark_type, category, comment)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(success=True, message=f"Bookmark added at {addr}")

    @handle_exceptions
    def delete_bookmark(self, address: str, bookmark_type: str = "Note", category: str = "") -> MutationResult:
        """Delete a bookmark at an address."""
        af = self.program.getAddressFactory()
        addr = af.getAddress(address.replace("0x", ""))
        if addr is None:
            raise ValueError(f"Invalid address: {address}")

        bm = self.program.getBookmarkManager()
        bookmark = bm.getBookmark(addr, bookmark_type, category)
        if bookmark is None:
            raise ValueError(f"No bookmark of type '{bookmark_type}' category '{category}' at {address}")

        tid = self.program.startTransaction("Delete bookmark")
        try:
            bm.removeBookmark(bookmark)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(success=True, message=f"Bookmark deleted at {addr}")

    # -----------------------------------------------------------------------
    # Tier 1b — Write tools (transactions required)
    # -----------------------------------------------------------------------

    @handle_exceptions
    def rename_function(self, name_or_address: str, new_name: str) -> MutationResult:
        """Rename a function. Supports namespace::name syntax for new_name."""
        from ghidra.program.model.symbol import SourceType

        func = self.find_function(name_or_address)
        old_name = func.getSymbol().getName(True)

        tid = self.program.startTransaction("Rename function")
        try:
            # Handle namespace syntax (e.g. "MyClass::myFunc")
            if "::" in new_name:
                parts = new_name.rsplit("::", 1)
                ns_name = parts[0]
                func_name = parts[1]

                st = self.program.getSymbolTable()
                ns = st.getNamespace(ns_name, None)
                if ns is None:
                    ns = st.createNameSpace(
                        None, ns_name, SourceType.USER_DEFINED
                    )
                func.setParentNamespace(ns)
                func.setName(func_name, SourceType.USER_DEFINED)
            else:
                func.setName(new_name, SourceType.USER_DEFINED)

            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True, message=f"Renamed '{old_name}' → '{new_name}'"
        )

    @handle_exceptions
    def rename_variable(
        self, function_name_or_address: str, old_var_name: str, new_var_name: str
    ) -> MutationResult:
        """Rename a local variable or parameter by decompiling and finding the HighSymbol."""
        from ghidra.app.decompiler import DecompileResults
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.model.symbol import SourceType
        from ghidra.util.task import ConsoleTaskMonitor

        func = self.find_function(function_name_or_address)
        monitor = ConsoleTaskMonitor()
        result: DecompileResults = self.decompiler.decompileFunction(func, 0, monitor)

        if result.getErrorMessage() != "":
            raise ValueError(f"Decompile failed: {result.getErrorMessage()}")

        high_func = result.getHighFunction()
        if high_func is None:
            raise ValueError("Could not obtain high function from decompilation.")

        # Find the symbol
        lsm = high_func.getLocalSymbolMap()
        target_sym = None
        for sym in lsm.getSymbols():
            if sym.getName() == old_var_name:
                target_sym = sym
                break

        if target_sym is None:
            available = [sym.getName() for sym in lsm.getSymbols()]
            raise ValueError(
                f"Variable '{old_var_name}' not found. Available: {available}"
            )

        tid = self.program.startTransaction("Rename variable")
        try:
            HighFunctionDBUtil.updateDBVariable(
                target_sym, new_var_name, None, SourceType.USER_DEFINED
            )
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True,
            message=f"Renamed variable '{old_var_name}' → '{new_var_name}' in {func.getSymbol().getName(True)}",
        )

    @handle_exceptions
    def set_comment(
        self,
        address: str,
        comment: str,
        comment_type: CommentType = CommentType.EOL,
        function_comment: bool = False,
    ) -> MutationResult:
        """Set a comment at an address or on a function.

        Args:
            address: Address or function name/address (for function plate comment).
            comment: The comment text.
            comment_type: EOL, PRE, POST, PLATE, or REPEATABLE.
            function_comment: If True, set as function-level plate comment.
        """
        from ghidra.program.model.listing import CodeUnit

        comment_type_map = {
            CommentType.EOL: CodeUnit.EOL_COMMENT,
            CommentType.PRE: CodeUnit.PRE_COMMENT,
            CommentType.POST: CodeUnit.POST_COMMENT,
            CommentType.PLATE: CodeUnit.PLATE_COMMENT,
            CommentType.REPEATABLE: CodeUnit.REPEATABLE_COMMENT,
        }

        tid = self.program.startTransaction("Set comment")
        try:
            if function_comment:
                func = self.find_function(address)
                func.setComment(comment)
            else:
                af = self.program.getAddressFactory()
                addr = af.getAddress(address.replace("0x", ""))
                if addr is None:
                    raise ValueError(f"Invalid address: {address}")

                listing = self.program.getListing()
                cu = listing.getCodeUnitAt(addr)
                if cu is None:
                    cu = listing.getCodeUnitContaining(addr)
                if cu is None:
                    raise ValueError(f"No code unit at address {address}")

                cu.setComment(comment_type_map[comment_type], comment)

            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(success=True, message=f"Comment set at {address}")

    @handle_exceptions
    def set_function_prototype(
        self, name_or_address: str, prototype: str
    ) -> MutationResult:
        """Set a function's signature from a C-style prototype string.

        Args:
            name_or_address: Function to modify.
            prototype: C prototype, e.g. "int main(int argc, char **argv)".
        """
        from ghidra.app.cmd.function import ApplyFunctionSignatureCmd
        from ghidra.app.util.parser import FunctionSignatureParser
        from ghidra.program.model.symbol import SourceType

        func = self.find_function(name_or_address)
        dtm = self.program.getDataTypeManager()

        parser = FunctionSignatureParser(dtm, None)
        sig = parser.parse(func.getSignature(), prototype)

        tid = self.program.startTransaction("Set function prototype")
        try:
            cmd = ApplyFunctionSignatureCmd(
                func.getEntryPoint(), sig, SourceType.USER_DEFINED
            )
            cmd.applyTo(self.program)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True,
            message=f"Prototype set for {func.getSymbol().getName(True)}: {prototype}",
        )

    @handle_exceptions
    def set_data_type_at(self, address: str, type_name: str) -> MutationResult:
        """Apply a data type at a given address.

        Args:
            address: The address to apply the type at.
            type_name: Name of the data type to apply.
        """
        af = self.program.getAddressFactory()
        addr = af.getAddress(address.replace("0x", ""))
        if addr is None:
            raise ValueError(f"Invalid address: {address}")

        dt = self._resolve_data_type(type_name)

        listing = self.program.getListing()
        tid = self.program.startTransaction("Set data type")
        try:
            listing.clearCodeUnits(addr, addr.add(dt.getLength() - 1), False)
            listing.createData(addr, dt)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True,
            message=f"Applied type '{type_name}' at {addr}",
        )

    @handle_exceptions
    def set_local_variable_type(
        self, function_name_or_address: str, var_name: str, type_name: str
    ) -> MutationResult:
        """Set the data type of a local variable via decompilation.

        Args:
            function_name_or_address: Function containing the variable.
            var_name: Name of the variable to retype.
            type_name: New data type name.
        """
        from ghidra.app.decompiler import DecompileResults
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.model.symbol import SourceType
        from ghidra.util.task import ConsoleTaskMonitor

        func = self.find_function(function_name_or_address)
        monitor = ConsoleTaskMonitor()
        result: DecompileResults = self.decompiler.decompileFunction(func, 0, monitor)

        if result.getErrorMessage() != "":
            raise ValueError(f"Decompile failed: {result.getErrorMessage()}")

        high_func = result.getHighFunction()
        if high_func is None:
            raise ValueError("Could not obtain high function from decompilation.")

        lsm = high_func.getLocalSymbolMap()
        target_sym = None
        for sym in lsm.getSymbols():
            if sym.getName() == var_name:
                target_sym = sym
                break

        if target_sym is None:
            available = [sym.getName() for sym in lsm.getSymbols()]
            raise ValueError(f"Variable '{var_name}' not found. Available: {available}")

        dt = self._resolve_data_type(type_name)

        tid = self.program.startTransaction("Set local variable type")
        try:
            HighFunctionDBUtil.updateDBVariable(
                target_sym, var_name, dt, SourceType.USER_DEFINED
            )
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True,
            message=f"Set type of '{var_name}' to '{type_name}' in {func.getSymbol().getName(True)}",
        )

    # -----------------------------------------------------------------------
    # Tier 2 — Advanced modification tools
    # -----------------------------------------------------------------------

    @handle_exceptions
    def write_bytes(
        self,
        address: str,
        hex_data: str,
        dry_run: bool = False,
    ) -> WriteBytesResult:
        """Write bytes to memory at a given address.

        Args:
            address: Target address.
            hex_data: Hex string of bytes to write (e.g. "90 90 90" or "909090").
            dry_run: If True, only report what would change, don't write.
        """
        clean = hex_data.replace(" ", "")
        if len(clean) % 2 != 0:
            raise ValueError("Hex data must have even number of hex characters.")

        new_data = bytes.fromhex(clean)
        if len(new_data) == 0:
            raise ValueError("No bytes to write.")
        if len(new_data) > 8192:
            raise ValueError("Cannot write more than 8192 bytes at once.")

        af = self.program.getAddressFactory()
        addr = af.getAddress(address.replace("0x", ""))
        if addr is None:
            raise ValueError(f"Invalid address: {address}")

        mem = self.program.getMemory()
        if not mem.contains(addr):
            raise ValueError(f"Address {address} is not in mapped memory.")

        # Read old bytes for undo information
        old_result = self.read_bytes(str(addr), len(new_data))
        old_hex = old_result.data

        if not dry_run:
            from jpype import JByte
            j_bytes = JByte[len(new_data)]  # type: ignore
            for i, b in enumerate(new_data):
                j_bytes[i] = JByte(b if b < 128 else b - 256)  # type: ignore

            tid = self.program.startTransaction("Write bytes")
            try:
                mem.setBytes(addr, j_bytes)
                self.program.endTransaction(tid, True)
            except Exception as e:
                self.program.endTransaction(tid, False)
                raise e

        return WriteBytesResult(
            address=str(addr),
            size=len(new_data),
            old_bytes=old_hex,
            new_bytes=clean.lower(),
            dry_run=dry_run,
        )

    @handle_exceptions
    def patch_instruction(
        self, address: str, assembly: str
    ) -> PatchInstructionResult:
        """Assemble an instruction at the given address, replacing existing bytes.

        Args:
            address: Address to patch.
            assembly: Assembly instruction string (e.g. "NOP", "MOV EAX, 0x1").
        """
        from ghidra.app.plugin.assembler import Assemblers

        af = self.program.getAddressFactory()
        addr = af.getAddress(address.replace("0x", ""))
        if addr is None:
            raise ValueError(f"Invalid address: {address}")

        asm = Assemblers.getAssembler(self.program)

        # Read old bytes (estimate: read 16 bytes, more than any single instruction)
        listing = self.program.getListing()
        old_insn = listing.getInstructionAt(addr)
        old_len = int(old_insn.getLength()) if old_insn else 16
        old_result = self.read_bytes(str(addr), old_len)

        tid = self.program.startTransaction("Patch instruction")
        try:
            result = asm.assemble(addr, assembly)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        # Read new bytes
        new_insn = listing.getInstructionAt(addr)
        new_len = int(new_insn.getLength()) if new_insn else old_len
        new_result = self.read_bytes(str(addr), new_len)

        return PatchInstructionResult(
            address=str(addr),
            old_bytes=old_result.data[:old_len * 2],
            new_bytes=new_result.data[:new_len * 2],
            instruction=assembly,
        )

    @handle_exceptions
    def create_struct(self, name: str, fields_definition: str | None = None, size: int = 0) -> MutationResult:
        """Create a new structure data type.

        Args:
            name: Structure name (can include category, e.g. "/my_structs/MyStruct").
            fields_definition: Optional C-style struct definition, e.g.
                "int field1; char field2[16]; void *next;"
            size: Initial size if no fields_definition provided. 0 = auto.
        """
        from ghidra.program.model.data import (
            CategoryPath,
            DataTypeConflictHandler,
            StructureDataType,
        )

        dtm = self.program.getDataTypeManager()

        # Parse category from name
        if "/" in name:
            last_slash = name.rfind("/")
            cat_path = CategoryPath(name[:last_slash] if name[:last_slash] else "/")
            struct_name = name[last_slash + 1:]
        else:
            cat_path = CategoryPath("/")
            struct_name = name

        tid = self.program.startTransaction("Create struct")
        try:
            if fields_definition:
                # Parse C fields using CParser
                c_text = f"typedef struct {struct_name} {{ {fields_definition} }} {struct_name};"
                from ghidra.app.util.cparser import CParser
                parser = CParser(dtm)
                parsed_dt = parser.parse(c_text)
                # CParser creates in root category; move to correct category
                parsed_dt.setCategoryPath(cat_path)
                dtm.addDataType(parsed_dt, DataTypeConflictHandler.REPLACE_HANDLER)
            else:
                struct_dt = StructureDataType(cat_path, struct_name, size)
                dtm.addDataType(struct_dt, DataTypeConflictHandler.REPLACE_HANDLER)

            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True, message=f"Structure '{struct_name}' created."
        )

    @handle_exceptions
    def modify_struct(self, name: str, fields_definition: str) -> MutationResult:
        """Modify an existing structure by replacing its fields.

        Args:
            name: Structure name to modify.
            fields_definition: New C-style field definitions to replace existing fields.
        """
        from ghidra.program.model.data import (
            DataTypeConflictHandler,
            Composite,
        )

        dt = self._resolve_data_type(name)
        if not isinstance(dt, Composite):
            raise ValueError(f"'{name}' is not a composite (struct/union) type.")

        dtm = self.program.getDataTypeManager()
        struct_name = dt.getName()
        original_cat_path = dt.getCategoryPath()

        tid = self.program.startTransaction("Modify struct")
        try:
            c_text = f"typedef struct {struct_name} {{ {fields_definition} }} {struct_name};"
            from ghidra.app.util.cparser import CParser
            parser = CParser(dtm)
            parsed_dt = parser.parse(c_text)
            # Preserve original category so we replace in-place, not in root
            parsed_dt.setCategoryPath(original_cat_path)
            dtm.addDataType(parsed_dt, DataTypeConflictHandler.REPLACE_HANDLER)
            self.program.endTransaction(tid, True)
        except Exception as e:
            self.program.endTransaction(tid, False)
            raise e

        return MutationResult(
            success=True, message=f"Structure '{struct_name}' modified."
        )

    # -----------------------------------------------------------------------
    # Tier 3 — Agent orchestration
    # -----------------------------------------------------------------------

    @handle_exceptions
    def list_all_functions_brief(self) -> list[FunctionListItem]:
        """Return a compact list of ALL functions (name, addr, size) for bulk processing."""
        fm = self.program.getFunctionManager()
        functions = fm.getFunctions(True)
        results: list[FunctionListItem] = []
        for func in functions:
            if func.isExternal():
                continue
            body = func.getBody()
            size = int(body.getNumAddresses()) if body else 0
            results.append(
                FunctionListItem(
                    name=func.getSymbol().getName(True),
                    address=str(func.getEntryPoint()),
                    size=size,
                )
            )
        return results

    @handle_exceptions
    def save_project(self) -> MutationResult:
        """Save the current program to the Ghidra project."""
        self.program_info.program.getDomainFile().save(None)
        return MutationResult(
            success=True,
            message=f"Project saved for {self.program_info.name}",
        )
