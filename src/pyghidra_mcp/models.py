from enum import Enum

from pydantic import BaseModel, Field


class DecompiledFunction(BaseModel):
    """Represents a single function decompiled by Ghidra."""

    name: str = Field(..., description="The name of the function.")
    code: str = Field(..., description="The decompiled pseudo-C code of the function.")
    signature: str | None = Field(None, description="The signature of the function.")


class ProgramBasicInfo(BaseModel):
    """Basic information about a program: name and analysis status"""

    name: str = Field(..., description="The name of the program.")
    analysis_complete: bool = Field(..., description="Indicates if program is ready to be used.")


class ProgramBasicInfos(BaseModel):
    """A container for a list of basic program information objects."""

    programs: list[ProgramBasicInfo] = Field(
        ..., description="A list of basic program information."
    )


class ProgramInfo(BaseModel):
    """Detailed information about a program (binary) loaded in Ghidra."""

    name: str = Field(..., description="The name of the program in Ghidra.")
    file_path: str | None = Field(None, description="The file path of the program on disk.")
    load_time: float | None = Field(
        None, description="The time it took to load the program in seconds."
    )
    analysis_complete: bool = Field(
        ..., description="Indicates if Ghidra's analysis of the program has completed."
    )
    metadata: dict = Field(..., description="A dictionary of metadata associated with the program.")
    code_collection: bool = Field(..., description="True if the chromadb code collection is ready")
    strings_collection: bool = Field(
        ..., description="True if the chromadb strings collection is ready"
    )


class ProgramInfos(BaseModel):
    """A container for a list of program information objects."""

    programs: list[ProgramInfo] = Field(..., description="A list of program information objects.")


class ExportInfo(BaseModel):
    """Represents a single exported function or symbol from a binary."""

    name: str = Field(..., description="The name of the export.")
    address: str = Field(..., description="The address of the export.")


class ExportInfos(BaseModel):
    """A container for a list of exports from a binary."""

    exports: list[ExportInfo] = Field(..., description="A list of exports.")


class ImportInfo(BaseModel):
    """Represents a single imported function or symbol."""

    name: str = Field(..., description="The name of the import.")
    library: str = Field(
        ..., description="The name of the library from which the symbol is imported."
    )


class ImportInfos(BaseModel):
    """A container for a list of imports."""

    imports: list[ImportInfo] = Field(..., description="A list of imports.")


class CrossReferenceInfo(BaseModel):
    """Represents a cross-reference to a specific address in the binary."""

    function_name: str | None = Field(
        None, description="The name of the function containing the cross-reference."
    )
    from_address: str = Field(..., description="The address where the cross-reference originates.")
    to_address: str = Field(..., description="The address that is being referenced.")
    type: str = Field(..., description="The type of the cross-reference.")


class CrossReferenceInfos(BaseModel):
    """A container for a list of cross-references."""

    cross_references: list[CrossReferenceInfo] = Field(
        ..., description="A list of cross-references."
    )


class SymbolInfo(BaseModel):
    """Represents a symbol within the binary."""

    name: str = Field(..., description="The name of the symbol.")
    address: str = Field(..., description="The address of the symbol.")
    type: str = Field(..., description="The type of the symbol.")
    namespace: str = Field(..., description="The namespace of the symbol.")
    source: str = Field(..., description="The source of the symbol.")
    refcount: int = Field(..., description="The reference count of the symbol.")
    external: bool = Field(..., description="Is symbol external.")


class SymbolSearchResults(BaseModel):
    """A container for a list of symbols found during a search."""

    symbols: list[SymbolInfo] = Field(
        ..., description="A list of symbols that match the search criteria."
    )


class SearchMode(str, Enum):
    """Search mode for code search."""

    SEMANTIC = "semantic"  # Vector similarity search
    LITERAL = "literal"  # Exact string match ($contains)


class CodeSearchResult(BaseModel):
    """Represents a single search result from the codebase."""

    function_name: str = Field(
        ..., description="The name of the function where the code was found."
    )
    code: str = Field(..., description="The psuedo-c code snippet")
    similarity: float = Field(..., description="The similarity score of the search result.")
    search_mode: SearchMode = Field(..., description="The search mode used for this result.")
    preview: str | None = Field(None, description="Truncated preview when include_full_code=False.")


class CodeSearchResults(BaseModel):
    """A container for a list of code search results"""

    results: list[CodeSearchResult] = Field(..., description="A list of code search results.")
    query: str = Field(..., description="The query used for the search.")
    search_mode: SearchMode = Field(..., description="The search mode used.")
    # Pagination
    returned_count: int = Field(..., description="Number of results returned in this response.")
    offset: int = Field(..., description="Offset used for pagination.")
    limit: int = Field(..., description="Limit used for pagination.")
    # Dual-mode counts - ALWAYS populated to help LLM decide on mode switching
    literal_total: int = Field(
        ..., description="Total functions containing literal match. 0 if none found."
    )
    semantic_total: int = Field(..., description="Estimated total for semantic search.")
    total_functions: int = Field(..., description="Total number of functions in the binary.")


class StringInfo(BaseModel):
    """Represents a string found within the binary."""

    value: str = Field(..., description="The value of the string.")
    address: str = Field(..., description="The address of the string.")


class StringSearchResult(StringInfo):
    """Represents a string search result found within the binary."""

    similarity: float = Field(..., description="The similarity score of the search result.")


class StringSearchResults(BaseModel):
    """A container for a list of string search results."""

    strings: list[StringSearchResult] = Field(..., description="A list of string search results.")


class BytesReadResult(BaseModel):
    """Represents the result of reading raw bytes from memory."""

    address: str = Field(..., description="The normalized address where bytes were read from.")
    size: int = Field(..., description="The actual number of bytes read.")
    data: str = Field(..., description="The raw bytes as a hexadecimal string.")


class CallGraphDirection(str, Enum):
    """Represents the direction of the call graph."""

    CALLING = "calling"
    CALLED = "called"


class CallGraphDisplayType(str, Enum):
    """Represents the display type of the call graph."""

    FLOW = "flow"
    FLOW_ENDS = "flow_ends"
    MIND = "mind"


class CallGraphResult(BaseModel):
    """Represents the result of a mermaidjs call graph generation."""

    function_name: str = Field(
        ..., description="The name of the function for which the call graph was generated."
    )
    direction: CallGraphDirection = Field(
        ..., description="The direction of the call graph (calling or called)."
    )
    display_type: CallGraphDisplayType = Field(
        ..., description="The type of the call graph visualization."
    )
    graph: str = Field(..., description="The MermaidJS markdown string for the call graph.")
    mermaid_url: str = Field(..., description="The MermaidJS image url")


# ---------------------------------------------------------------------------
# New models for GhidrAssist-equivalent tools
# ---------------------------------------------------------------------------


class FunctionListItem(BaseModel):
    """Brief function entry for list/pagination."""

    name: str = Field(..., description="Function name (fully qualified).")
    address: str = Field(..., description="Entry point address.")
    size: int = Field(..., description="Function body size in bytes.")


class FunctionListResult(BaseModel):
    """Paginated list of functions."""

    functions: list[FunctionListItem] = Field(..., description="List of functions.")
    total: int = Field(..., description="Total number of matching functions.")
    offset: int = Field(0, description="Offset used for pagination.")
    limit: int = Field(100, description="Limit used for pagination.")


class ParameterInfo(BaseModel):
    """Function parameter descriptor."""

    name: str = Field(..., description="Parameter name.")
    data_type: str = Field(..., description="Data type of the parameter.")
    ordinal: int = Field(..., description="Parameter ordinal position.")
    storage: str = Field(..., description="Storage location (register/stack).")


class FunctionInfo(BaseModel):
    """Detailed information about a single function."""

    name: str = Field(..., description="Fully qualified function name.")
    entry_address: str = Field(..., description="Entry point address.")
    size: int = Field(..., description="Function body size in bytes.")
    signature: str = Field(..., description="Full function signature.")
    calling_convention: str | None = Field(None, description="Calling convention name.")
    return_type: str = Field(..., description="Return type as string.")
    parameters: list[ParameterInfo] = Field(..., description="Function parameters.")
    is_thunk: bool = Field(..., description="True if this is a thunk function.")
    is_external: bool = Field(..., description="True if this is an external function.")
    caller_count: int = Field(..., description="Number of functions calling this function.")
    callee_count: int = Field(..., description="Number of functions called by this function.")
    namespace: str = Field(..., description="Namespace of the function.")


class ByteSearchMatch(BaseModel):
    """A single byte-pattern match."""

    address: str = Field(..., description="Address where the pattern was found.")


class ByteSearchResult(BaseModel):
    """Result of a byte-pattern search."""

    pattern: str = Field(..., description="The hex pattern that was searched for.")
    matches: list[ByteSearchMatch] = Field(..., description="List of matching addresses.")
    total: int = Field(..., description="Number of matches returned.")
    truncated: bool = Field(False, description="True if more matches exist beyond the returned set.")


class BasicBlockInfo(BaseModel):
    """A single basic block in a function's CFG."""

    start: str = Field(..., description="Start address of the block.")
    end: str = Field(..., description="End address of the block (exclusive).")
    size: int = Field(..., description="Size of the block in bytes.")
    successors: list[str] = Field(..., description="Addresses of successor blocks.")
    predecessors: list[str] = Field(..., description="Addresses of predecessor blocks.")


class BasicBlocksResult(BaseModel):
    """CFG basic blocks for a function."""

    function_name: str = Field(..., description="Name of the function.")
    entry_address: str = Field(..., description="Entry point address of the function.")
    blocks: list[BasicBlockInfo] = Field(..., description="List of basic blocks.")
    total_blocks: int = Field(..., description="Total number of blocks.")


class SegmentInfo(BaseModel):
    """Memory segment / block descriptor."""

    name: str = Field(..., description="Segment name.")
    start: str = Field(..., description="Start address.")
    end: str = Field(..., description="End address.")
    size: int = Field(..., description="Segment size in bytes.")
    read: bool = Field(..., description="Readable.")
    write: bool = Field(..., description="Writable.")
    execute: bool = Field(..., description="Executable.")
    initialized: bool = Field(..., description="Contains initialized data.")


class SegmentListResult(BaseModel):
    """List of memory segments."""

    segments: list[SegmentInfo] = Field(..., description="List of memory segments.")


class DataTypeFieldInfo(BaseModel):
    """Field within a composite data type (struct/union)."""

    name: str | None = Field(None, description="Field name.")
    data_type: str = Field(..., description="Data type of the field.")
    offset: int = Field(..., description="Offset within the structure.")
    size: int = Field(..., description="Size in bytes.")
    comment: str | None = Field(None, description="Field comment.")


class EnumValueInfo(BaseModel):
    """Value within an enum data type."""

    name: str = Field(..., description="Enum constant name.")
    value: int = Field(..., description="Numeric value.")


class DataTypeInfo(BaseModel):
    """Detailed data type information."""

    name: str = Field(..., description="Data type name.")
    category: str = Field(..., description="Category path.")
    kind: str = Field(..., description="Kind: struct, union, enum, typedef, pointer, etc.")
    size: int = Field(..., description="Size in bytes (-1 if variable).")
    description: str | None = Field(None, description="Data type description.")
    fields: list[DataTypeFieldInfo] | None = Field(
        None, description="Fields for struct/union types."
    )
    enum_values: list[EnumValueInfo] | None = Field(
        None, description="Values for enum types."
    )
    typedef_base: str | None = Field(
        None, description="Base type for typedef types."
    )


class DataTypeListItem(BaseModel):
    """Brief data type entry for listing."""

    name: str = Field(..., description="Data type name.")
    category: str = Field(..., description="Category path.")
    kind: str = Field(..., description="Kind: struct, union, enum, typedef, etc.")
    size: int = Field(..., description="Size in bytes.")


class DataTypeListResult(BaseModel):
    """Paginated list of data types."""

    data_types: list[DataTypeListItem] = Field(..., description="List of data types.")
    total: int = Field(..., description="Total number of matching data types.")


class BookmarkInfo(BaseModel):
    """A Ghidra bookmark."""

    address: str = Field(..., description="Address of the bookmark.")
    type: str = Field(..., description="Bookmark type (e.g. Note, Info, Warning, Error, Analysis).")
    category: str = Field(..., description="Bookmark category.")
    comment: str = Field(..., description="Bookmark comment.")


class BookmarkListResult(BaseModel):
    """List of bookmarks."""

    bookmarks: list[BookmarkInfo] = Field(..., description="List of bookmarks.")
    total: int = Field(..., description="Total number of bookmarks.")


class CommentType(str, Enum):
    """Ghidra comment types."""

    EOL = "EOL"
    PRE = "PRE"
    POST = "POST"
    PLATE = "PLATE"
    REPEATABLE = "REPEATABLE"


class MutationResult(BaseModel):
    """Generic result for write/mutation operations."""

    success: bool = Field(..., description="Whether the operation succeeded.")
    message: str = Field(..., description="Human-readable result message.")


class WriteBytesResult(BaseModel):
    """Result of write_bytes operation."""

    address: str = Field(..., description="Address where bytes were written.")
    size: int = Field(..., description="Number of bytes written.")
    old_bytes: str = Field(..., description="Original bytes as hex string (for undo).")
    new_bytes: str = Field(..., description="New bytes as hex string.")
    dry_run: bool = Field(..., description="True if this was a dry-run (no actual write).")


class PatchInstructionResult(BaseModel):
    """Result of patch_instruction operation."""

    address: str = Field(..., description="Address where instruction was assembled.")
    old_bytes: str = Field(..., description="Original bytes as hex string.")
    new_bytes: str = Field(..., description="Assembled instruction bytes as hex string.")
    instruction: str = Field(..., description="The assembly instruction that was written.")
