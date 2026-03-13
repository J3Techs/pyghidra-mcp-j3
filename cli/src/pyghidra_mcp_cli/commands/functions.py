"""Function-related commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.group()
def functions() -> None:
    """Function listing, info, and bulk export."""
    pass


@functions.command(name="list")
@binary_option
@click.option("-q", "--query", default=None, help="Filter by name.")
@click.option("-m", "--mode", type=click.Choice(["substring", "wildcard", "regex"]),
              default="substring", help="Match mode.")
@click.option("-o", "--offset", type=int, default=0, help="Offset.")
@click.option("-l", "--limit", type=int, default=100, help="Limit.")
@click.option("--thunks/--no-thunks", default=False, help="Include thunks.")
@click.option("--externals/--no-externals", default=False, help="Include externals.")
@click.pass_context
def list_functions(ctx, binary_name, query, mode, offset, limit, thunks, externals):
    """List functions with optional filtering."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.list_functions(
                binary_name, query=query, match_mode=mode, offset=offset,
                limit=limit, include_thunks=thunks, include_externals=externals,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@functions.command(name="info")
@binary_option
@click.argument("name_or_address")
@click.pass_context
def function_info(ctx, binary_name, name_or_address):
    """Get detailed info about a function."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.get_function_info(binary_name, name_or_address)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@functions.command(name="brief")
@binary_option
@click.pass_context
def functions_brief(ctx, binary_name):
    """Get compact list of ALL functions (name, addr, size)."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.list_all_functions_brief(binary_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
