"""
MCP Tool handlers for pyghidra-mcp.

This module contains all MCP tool implementations with centralized error handling.
"""

import functools
import logging

from mcp.server.fastmcp import Context
from mcp.shared.exceptions import McpError
from mcp.types import INTERNAL_ERROR, INVALID_PARAMS, ErrorData

from pyghidra_mcp.context import PyGhidraContext
from pyghidra_mcp.models import (
    BasicBlocksResult,
    BookmarkListResult,
    ByteSearchResult,
    BytesReadResult,
    CallGraphDirection,
    CallGraphDisplayType,
    CallGraphResult,
    CodeSearchResults,
    CommentType,
    CrossReferenceInfos,
    DataTypeInfo,
    DataTypeListResult,
    DecompiledFunction,
    ExportInfos,
    FunctionInfo,
    FunctionListItem,
    FunctionListResult,
    ImportInfos,
    MutationResult,
    PatchInstructionResult,
    ProgramInfo,
    ProgramInfos,
    SearchMode,
    SegmentListResult,
    StringSearchResults,
    SymbolSearchResults,
    WriteBytesResult,
)
from pyghidra_mcp.tools import GhidraTools

logger = logging.getLogger(__name__)


def _get_action_name(func_name: str) -> str:
    """Derives a gerund action name from a function name."""
    action = func_name.replace("_", " ")
    words = action.split()
    if words and not words[0].endswith("ing"):
        first = words[0]
        if first.endswith("e"):
            words[0] = first[:-1] + "ing"
        else:
            words[0] = first + "ing"
    return " ".join(words)


def mcp_error_handler(func):
    """
    Decorator that provides centralized error handling for MCP tools.
    """
    action = _get_action_name(func.__name__)

    def handle_error(e):
        if isinstance(e, ValueError):
            return McpError(ErrorData(code=INVALID_PARAMS, message=str(e)))
        if isinstance(e, McpError):
            return e
        return McpError(ErrorData(code=INTERNAL_ERROR, message=f"Error {action}: {e!s}"))

    @functools.wraps(func)
    async def async_wrapper(*args, **kwargs):
        try:
            return await func(*args, **kwargs)
        except Exception as e:
            raise handle_error(e) from e

    @functools.wraps(func)
    def sync_wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            raise handle_error(e) from e

    import asyncio

    return async_wrapper if asyncio.iscoroutinefunction(func) else sync_wrapper


# MCP Tool Implementations
# ---------------------------------------------------------------------------------


@mcp_error_handler
async def decompile_function(
    binary_name: str, name_or_address: str, ctx: Context
) -> DecompiledFunction:
    """Decompiles a function in a specified binary and returns its pseudo-C code.

    Args:
        binary_name: The name of the binary containing the function.
        name_or_address: The name or address of the function to decompile.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.decompile_function_by_name_or_addr(name_or_address)


@mcp_error_handler
def search_symbols_by_name(
    binary_name: str, query: str, ctx: Context, offset: int = 0, limit: int = 25
) -> SymbolSearchResults:
    """Searches for symbols, including functions, within a binary by name.

    This tool searches for symbols by a case-insensitive substring. Symbols include
    Functions, Labels, Classes, Namespaces, Externals, Dynamics, Libraries,
    Global Variables, Parameters, and Local Variables.

    Args:
        binary_name: The name of the binary to search within.
        query: The substring to search for in symbol names (case-insensitive).
        offset: The number of results to skip.
        limit: The maximum number of results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    symbols = tools.search_symbols_by_name(query, offset, limit)
    return SymbolSearchResults(symbols=symbols)


@mcp_error_handler
def search_code(
    binary_name: str,
    query: str,
    ctx: Context,
    limit: int = 5,
    offset: int = 0,
    search_mode: SearchMode = SearchMode.SEMANTIC,
    include_full_code: bool = True,
    preview_length: int = 500,
    similarity_threshold: float = 0.0,
) -> CodeSearchResults:
    """
    Perform a code search over a binary's decompiled pseudo C output.

    Supports two search modes:
    - **semantic**: Vector similarity search for meaning-based matching (default)
    - **literal**: Exact string matching using $contains for precise text matches

    Results always include counts to help
    decide if switching modes would yield better results

    For best results provide a short distinctive query such as a function
    signature or key logic snippet to minimize irrelevant matches.

    Args:
        binary_name: Name of the binary to search within.
        query: Code snippet, signature, or exact text to search for.
        limit: Maximum number of results to return (default: 5).
        offset: Number of results to skip for pagination (default: 0).
        search_mode: Search mode - 'semantic' or 'literal' (default: semantic).
        include_full_code: If True, return full function code. If False, return truncated preview.
        preview_length: Length of preview in characters when include_full_code=False (default: 500).
        similarity_threshold: Minimum similarity score (0.0-1.0) for semantic results
            (default: 0.0).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.search_code(
        query=query,
        limit=limit,
        offset=offset,
        search_mode=search_mode,
        include_full_code=include_full_code,
        preview_length=preview_length,
        similarity_threshold=similarity_threshold,
    )


@mcp_error_handler
def list_project_binaries(ctx: Context) -> ProgramInfos:
    """
    Retrieve binary name, path, and analysis status for every program (binary) currently
    loaded in the active project.

    Returns a structured list of program entries, each containing:
    - name: The display name of the program
    - file_path: Absolute path to the binary file on disk (if available)
    - load_time: Timestamp when the program was loaded into the project
    - analysis_complete: Boolean indicating if automated analysis has finished

    Use this to inspect the full set of binaries in the project, monitor analysis
    progress, or drive follow up actions such as listing imports/exports or running
    code searches on specific programs.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_infos = []
    for name, pi in pyghidra_context.programs.items():
        program_infos.append(
            ProgramInfo(
                name=name,
                file_path=str(pi.file_path) if pi.file_path else None,
                load_time=pi.load_time,
                analysis_complete=pi.analysis_complete,
                metadata={},
                code_collection=pi.code_collection is not None,
                strings_collection=pi.strings_collection is not None,
            )
        )
    return ProgramInfos(programs=program_infos)


@mcp_error_handler
def list_project_binary_metadata(binary_name: str, ctx: Context) -> dict:
    """
    Retrieve detailed metadata for a specified binary.

    Returns a dictionary containing properties such as architecture, compiler,
    endianness, file hashes, and analysis counts (functions, symbols, etc.).

    Args:
        binary_name: The name of the binary to retrieve metadata for.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    return program_info.metadata


@mcp_error_handler
async def delete_project_binary(binary_name: str, ctx: Context) -> str:
    """Deletes a binary (program) from the project.

    Args:
        binary_name: The name of the binary to delete.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    if pyghidra_context.delete_program(binary_name):
        return f"Successfully deleted binary: {binary_name}"
    else:
        raise McpError(
            ErrorData(
                code=INVALID_PARAMS,
                message=f"Binary '{binary_name}' not found or could not be deleted.",
            )
        )


@mcp_error_handler
def list_exports(
    binary_name: str,
    ctx: Context,
    query: str = ".*",
    offset: int = 0,
    limit: int = 25,
) -> ExportInfos:
    """
    Retrieve exported functions and symbols from a given binary,
    with optional regex filtering to focus on only the most relevant items.

    For large binaries, using the `query` parameter is strongly recommended
    to reduce noise and improve downstream reasoning. Specify a substring
    or regex to match export names. For example: `query="init"`
    to list only initialization-related exports.

    Args:
        binary_name: Name of the binary to inspect.
        query: Strongly recommended. Regex pattern to match specific
               export names. Use to limit irrelevant results and narrow
               context for analysis.
        offset: Number of matching results to skip (for pagination).
        limit: Maximum number of results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    exports = tools.list_exports(query=query, offset=offset, limit=limit)
    return ExportInfos(exports=exports)


@mcp_error_handler
def list_imports(
    binary_name: str,
    ctx: Context,
    query: str = ".*",
    offset: int = 0,
    limit: int = 25,
) -> ImportInfos:
    """
    Retrieve imported functions and symbols from a given binary,
    with optional filtering to return only the most relevant matches.

    This tool is most effective when you use the `query` parameter to
    focus results — especially for large binaries — by specifying a
    substring or regex that matches the desired import names.
    For example: `query="socket"` to only see socket-related imports.

    Args:
        binary_name: Name of the binary to inspect.
        query: Strongly recommended. Regex pattern to match specific
               import names. Use to reduce irrelevant results and narrow
               context for downstream reasoning.
        offset: Number of matching results to skip (for pagination).
        limit: Maximum number of results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    imports = tools.list_imports(query=query, offset=offset, limit=limit)
    return ImportInfos(imports=imports)


@mcp_error_handler
def list_cross_references(
    binary_name: str, name_or_address: str, ctx: Context
) -> CrossReferenceInfos:
    """Finds and lists all cross-references (x-refs) to a given function, symbol, or address within
    a binary. This is crucial for understanding how code and data are used and related.
    If an exact match for a function or symbol is not found,
    the error message will suggest other symbols that are close matches.

    Args:
        binary_name: The name of the binary to search for cross-references in.
        name_or_address: The name of the function, symbol, or a specific address (e.g., '0x1004010')
        to find cross-references to.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    cross_references = tools.list_cross_references(name_or_address)
    return CrossReferenceInfos(cross_references=cross_references)


@mcp_error_handler
def search_strings(
    binary_name: str,
    ctx: Context,
    query: str,
    limit: int = 100,
) -> StringSearchResults:
    """Searches for strings within a binary by name.
    This can be very useful to gain general understanding of behaviors.

    Args:
        binary_name: The name of the binary to search within.
        query: A query to filter strings by.
        limit: The maximum number of results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    strings = tools.search_strings(query=query, limit=limit)
    return StringSearchResults(strings=strings)


@mcp_error_handler
def read_bytes(binary_name: str, ctx: Context, address: str, size: int = 32) -> BytesReadResult:
    """Reads raw bytes from memory at a specified address.

    Args:
        binary_name: The name of the binary to read bytes from.
        address: The memory address to read from (supports hex format with or without 0x prefix).
        size: The number of bytes to read (default: 32, max: 8192).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.read_bytes(address=address, size=size)


@mcp_error_handler
def gen_callgraph(
    binary_name: str,
    function_name: str,
    ctx: Context,
    direction: CallGraphDirection = CallGraphDirection.CALLING,
    display_type: CallGraphDisplayType = CallGraphDisplayType.FLOW,
    condense_threshold: int = 50,
    top_layers: int = 3,
    bottom_layers: int = 3,
    max_run_time: int = 120,
) -> CallGraphResult:
    """Generates a mermaidjs function call graph for a specified function.

    Typically the 'calling' callgraph is most useful.
    The resulting graph string is mermaidjs format. This output is critical for correct rendering.
    The graph details function calls originating from (calling) or terminating at (called)
    the target function.

    Args:
        binary_name: The name of the binary containing the function.
        function_name: The name of the function to generate the call graph for.
        direction: Direction of the call graph (calling or called).
        display_type: Format of the graph (flow, flow_ends).
        condense_threshold: Maximum number of edges before graph condensation is triggered.
        top_layers: Number of top layers to show in a condensed graph.
        bottom_layers: Number of bottom layers to show in a condensed graph.
        max_run_time: Maximum run time in seconds (default: 120).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.gen_callgraph(
        function_name_or_address=function_name,
        cg_direction=direction,
        cg_display_type=display_type,
        include_refs=True,
        max_depth=None,
        max_run_time=max_run_time,
        condense_threshold=condense_threshold,
        top_layers=top_layers,
        bottom_layers=bottom_layers,
    )


@mcp_error_handler
def import_binary(binary_path: str, ctx: Context) -> str:
    """Imports a binary from a designated path into the current Ghidra project.

    Args:
        binary_path: The path to the binary file to import.
    """
    # We would like to do context progress updates, but until that is more
    # widely supported by clients, we will resort to this
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    pyghidra_context.import_binary_backgrounded(binary_path)
    return (
        f"Importing {binary_path} in the background."
        "When ready, it will appear analyzed in binary list."
    )


# ---------------------------------------------------------------------------
# Tier 1a — Read tools
# ---------------------------------------------------------------------------


@mcp_error_handler
def list_functions(
    binary_name: str,
    ctx: Context,
    query: str | None = None,
    match_mode: str = "substring",
    offset: int = 0,
    limit: int = 100,
    include_thunks: bool = False,
    include_externals: bool = False,
) -> FunctionListResult:
    """List functions in a binary with optional filtering and pagination.

    Supports three match modes:
    - **substring**: Case-insensitive substring match (default).
    - **wildcard**: Glob-style matching with * and ? wildcards.
    - **regex**: Full regex matching.

    Args:
        binary_name: Name of the binary.
        query: Optional filter string.
        match_mode: 'substring', 'wildcard', or 'regex'.
        offset: Number of results to skip.
        limit: Maximum results to return.
        include_thunks: Include thunk functions.
        include_externals: Include external functions.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.list_functions(
        query=query,
        match_mode=match_mode,
        offset=offset,
        limit=limit,
        include_thunks=include_thunks,
        include_externals=include_externals,
    )


@mcp_error_handler
def get_function_info(
    binary_name: str, name_or_address: str, ctx: Context
) -> FunctionInfo:
    """Get detailed information about a specific function.

    Returns entry address, size, parameters, calling convention, signature,
    thunk/external status, and caller/callee counts.

    Args:
        binary_name: Name of the binary.
        name_or_address: Function name or entry point address.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.get_function_info(name_or_address)


@mcp_error_handler
def search_bytes(
    binary_name: str,
    hex_pattern: str,
    ctx: Context,
    max_results: int = 100,
    address_range_start: str | None = None,
    address_range_end: str | None = None,
) -> ByteSearchResult:
    """Search for a hex byte pattern with optional ?? wildcards.

    Examples: "48 89 5C ?? 08", "488B05", "90 90 ?? ?? FF 15"

    Args:
        binary_name: Name of the binary.
        hex_pattern: Hex string with optional ?? wildcards (spaces optional).
        max_results: Maximum matches to return.
        address_range_start: Optional start address for search range.
        address_range_end: Optional end address for search range.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.search_bytes(
        hex_pattern=hex_pattern,
        max_results=max_results,
        address_range_start=address_range_start,
        address_range_end=address_range_end,
    )


@mcp_error_handler
def get_basic_blocks(
    binary_name: str, name_or_address: str, ctx: Context
) -> BasicBlocksResult:
    """Get CFG basic blocks for a function.

    Returns each block's start/end address, size, successors, and predecessors.

    Args:
        binary_name: Name of the binary.
        name_or_address: Function name or entry point address.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.get_basic_blocks(name_or_address)


@mcp_error_handler
def list_segments(binary_name: str, ctx: Context) -> SegmentListResult:
    """List all memory segments (blocks) in a binary.

    Returns name, address range, size, and permission flags (R/W/X) for each segment.

    Args:
        binary_name: Name of the binary.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.list_segments()


@mcp_error_handler
def list_data_types(
    binary_name: str,
    ctx: Context,
    query: str | None = None,
    category: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> DataTypeListResult:
    """List data types in a binary, with optional name/category filtering.

    Args:
        binary_name: Name of the binary.
        query: Filter by data type name (case-insensitive substring).
        category: Filter by category path (case-insensitive substring).
        offset: Number of results to skip.
        limit: Maximum results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.list_data_types(query=query, category=category, offset=offset, limit=limit)


@mcp_error_handler
def get_data_type(binary_name: str, type_name: str, ctx: Context) -> DataTypeInfo:
    """Get detailed information about a specific data type.

    Returns fields for structs/unions, values for enums, and base type for typedefs.

    Args:
        binary_name: Name of the binary.
        type_name: Data type name or category path (e.g. "/MyCategory/MyStruct").
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.get_data_type(type_name)


@mcp_error_handler
def list_bookmarks(
    binary_name: str,
    ctx: Context,
    bookmark_type: str | None = None,
    offset: int = 0,
    limit: int = 100,
) -> BookmarkListResult:
    """List bookmarks in a binary.

    Args:
        binary_name: Name of the binary.
        bookmark_type: Optional filter by bookmark type (Note, Info, Warning, Error, Analysis).
        offset: Number of results to skip.
        limit: Maximum results to return.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.list_bookmarks(bookmark_type=bookmark_type, offset=offset, limit=limit)


@mcp_error_handler
def add_bookmark(
    binary_name: str,
    address: str,
    ctx: Context,
    bookmark_type: str = "Note",
    category: str = "",
    comment: str = "",
) -> MutationResult:
    """Add a bookmark at an address.

    Args:
        binary_name: Name of the binary.
        address: Address for the bookmark.
        bookmark_type: Bookmark type (Note, Info, Warning, Error).
        category: Bookmark category.
        comment: Bookmark comment.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.add_bookmark(address=address, bookmark_type=bookmark_type, category=category, comment=comment)


@mcp_error_handler
def delete_bookmark(
    binary_name: str,
    address: str,
    ctx: Context,
    bookmark_type: str = "Note",
    category: str = "",
) -> MutationResult:
    """Delete a bookmark at an address.

    Args:
        binary_name: Name of the binary.
        address: Address of the bookmark.
        bookmark_type: Bookmark type to delete.
        category: Bookmark category.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.delete_bookmark(address=address, bookmark_type=bookmark_type, category=category)


# ---------------------------------------------------------------------------
# Tier 1b — Write tools
# ---------------------------------------------------------------------------


@mcp_error_handler
def rename_function(
    binary_name: str, name_or_address: str, new_name: str, ctx: Context
) -> MutationResult:
    """Rename a function. Supports namespace::name syntax for the new name.

    Args:
        binary_name: Name of the binary.
        name_or_address: Current function name or entry point address.
        new_name: New name for the function (supports "Namespace::FuncName" syntax).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.rename_function(name_or_address, new_name)


@mcp_error_handler
def rename_variable(
    binary_name: str,
    function_name_or_address: str,
    old_var_name: str,
    new_var_name: str,
    ctx: Context,
) -> MutationResult:
    """Rename a local variable or parameter in a function.

    Decompiles the function to find the variable's HighSymbol, then renames it.

    Args:
        binary_name: Name of the binary.
        function_name_or_address: Function containing the variable.
        old_var_name: Current variable name.
        new_var_name: New variable name.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.rename_variable(function_name_or_address, old_var_name, new_var_name)


@mcp_error_handler
def set_comment(
    binary_name: str,
    address: str,
    comment: str,
    ctx: Context,
    comment_type: CommentType = CommentType.EOL,
    function_comment: bool = False,
) -> MutationResult:
    """Set a comment at an address or on a function.

    Args:
        binary_name: Name of the binary.
        address: Address (or function name/address for function plate comment).
        comment: The comment text.
        comment_type: EOL, PRE, POST, PLATE, or REPEATABLE.
        function_comment: If True, set as function-level comment (ignores comment_type).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.set_comment(
        address=address,
        comment=comment,
        comment_type=comment_type,
        function_comment=function_comment,
    )


@mcp_error_handler
def set_function_prototype(
    binary_name: str, name_or_address: str, prototype: str, ctx: Context
) -> MutationResult:
    """Set a function's signature from a C-style prototype.

    Example: "int main(int argc, char **argv)"

    Args:
        binary_name: Name of the binary.
        name_or_address: Function to modify.
        prototype: C function prototype string.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.set_function_prototype(name_or_address, prototype)


@mcp_error_handler
def set_data_type(
    binary_name: str, address: str, type_name: str, ctx: Context
) -> MutationResult:
    """Apply a data type at a given address.

    Args:
        binary_name: Name of the binary.
        address: Target address.
        type_name: Data type name to apply.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.set_data_type_at(address, type_name)


@mcp_error_handler
def set_local_variable_type(
    binary_name: str,
    function_name_or_address: str,
    var_name: str,
    type_name: str,
    ctx: Context,
) -> MutationResult:
    """Set the data type of a local variable or parameter in a function.

    Args:
        binary_name: Name of the binary.
        function_name_or_address: Function containing the variable.
        var_name: Variable name to retype.
        type_name: New data type name.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.set_local_variable_type(function_name_or_address, var_name, type_name)


# ---------------------------------------------------------------------------
# Tier 2 — Advanced modification
# ---------------------------------------------------------------------------


@mcp_error_handler
def write_bytes(
    binary_name: str,
    address: str,
    hex_data: str,
    ctx: Context,
    dry_run: bool = False,
) -> WriteBytesResult:
    """Write raw bytes to memory at a specified address.

    Returns old bytes (for undo) and new bytes. Use dry_run=True to preview changes.

    Args:
        binary_name: Name of the binary.
        address: Target address.
        hex_data: Hex bytes to write (e.g. "90 90 90" or "909090").
        dry_run: If True, only report what would change without writing.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.write_bytes(address=address, hex_data=hex_data, dry_run=dry_run)


@mcp_error_handler
def patch_instruction(
    binary_name: str, address: str, assembly: str, ctx: Context
) -> PatchInstructionResult:
    """Assemble an instruction at a given address, replacing existing bytes.

    Args:
        binary_name: Name of the binary.
        address: Address to patch.
        assembly: Assembly instruction (e.g. "NOP", "MOV EAX, 0x1").
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.patch_instruction(address=address, assembly=assembly)


@mcp_error_handler
def create_struct(
    binary_name: str,
    name: str,
    ctx: Context,
    fields_definition: str | None = None,
    size: int = 0,
) -> MutationResult:
    """Create a new structure data type.

    Args:
        binary_name: Name of the binary.
        name: Structure name (can include category path, e.g. "/my_cat/MyStruct").
        fields_definition: Optional C-style fields (e.g. "int x; char name[32]; void *next;").
        size: Initial size in bytes if no fields_definition (0 = auto).
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.create_struct(name=name, fields_definition=fields_definition, size=size)


@mcp_error_handler
def modify_struct(
    binary_name: str, name: str, fields_definition: str, ctx: Context
) -> MutationResult:
    """Modify an existing structure by replacing its field definitions.

    Args:
        binary_name: Name of the binary.
        name: Structure name to modify.
        fields_definition: New C-style field definitions to replace existing fields.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.modify_struct(name=name, fields_definition=fields_definition)


# ---------------------------------------------------------------------------
# Tier 3 — Agent orchestration
# ---------------------------------------------------------------------------


@mcp_error_handler
def list_all_functions_brief(
    binary_name: str, ctx: Context
) -> list[FunctionListItem]:
    """Get a compact list of ALL non-external functions for bulk processing.

    Returns [{name, address, size}] for every function. Useful for job distribution
    or building a complete function map.

    Args:
        binary_name: Name of the binary.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.list_all_functions_brief()


@mcp_error_handler
def save_project(binary_name: str, ctx: Context) -> MutationResult:
    """Save the current program state to the Ghidra project.

    Call this after batch modifications to persist changes to disk.

    Args:
        binary_name: Name of the binary to save.
    """
    pyghidra_context: PyGhidraContext = ctx.request_context.lifespan_context
    program_info = pyghidra_context.get_program_info(binary_name)
    tools = GhidraTools(program_info)
    return tools.save_project()
