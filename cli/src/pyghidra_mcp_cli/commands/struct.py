"""Struct commands for pyghidra-mcp CLI."""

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
def struct() -> None:
    """Create and modify structure data types."""
    pass


@struct.command(name="create")
@binary_option
@click.argument("name")
@click.option("-f", "--fields", default=None, help='C-style fields, e.g. "int x; char name[32];"')
@click.option("-s", "--size", type=int, default=0, help="Initial size (if no fields).")
@click.pass_context
def create_struct(ctx, binary_name, name, fields, size):
    """Create a new structure data type."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.create_struct(binary_name, name, fields_definition=fields, size=size)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@struct.command(name="modify")
@binary_option
@click.argument("name")
@click.argument("fields")
@click.pass_context
def modify_struct(ctx, binary_name, name, fields):
    """Modify an existing structure's fields.

    Example: pyghidra-mcp-cli struct modify -b mybin MyStruct "int x; char y[16];"
    """
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.modify_struct(binary_name, name, fields)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
