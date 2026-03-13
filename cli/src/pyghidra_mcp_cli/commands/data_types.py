"""Data type commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.group(name="data-types")
def data_types() -> None:
    """List and inspect data types."""
    pass


@data_types.command(name="list")
@binary_option
@click.option("-q", "--query", default=None, help="Filter by name.")
@click.option("-c", "--category", default=None, help="Filter by category.")
@click.option("-o", "--offset", type=int, default=0, help="Offset.")
@click.option("-l", "--limit", type=int, default=100, help="Limit.")
@click.pass_context
def list_types(ctx, binary_name, query, category, offset, limit):
    """List data types."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.list_data_types(
                binary_name, query=query, category=category, offset=offset, limit=limit,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@data_types.command(name="info")
@binary_option
@click.argument("type_name")
@click.pass_context
def type_info(ctx, binary_name, type_name):
    """Get detailed info about a data type."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.get_data_type(binary_name, type_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
