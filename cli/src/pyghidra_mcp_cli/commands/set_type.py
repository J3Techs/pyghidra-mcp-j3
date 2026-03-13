"""Set-type commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.group(name="set-type")
def set_type_cmd() -> None:
    """Set data types at addresses or on variables."""
    pass


@set_type_cmd.command(name="address")
@binary_option
@click.argument("address")
@click.argument("type_name")
@click.pass_context
def set_type_at_address(ctx, binary_name, address, type_name):
    """Apply a data type at an address."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.set_data_type(binary_name, address, type_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@set_type_cmd.command(name="variable")
@binary_option
@click.option("-f", "--function", "func_name", required=True, help="Function name or address.")
@click.argument("var_name")
@click.argument("type_name")
@click.pass_context
def set_variable_type(ctx, binary_name, func_name, var_name, type_name):
    """Set the data type of a local variable."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.set_local_variable_type(binary_name, func_name, var_name, type_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
