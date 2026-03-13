"""Rename commands for pyghidra-mcp CLI."""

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
def rename() -> None:
    """Rename functions and variables."""
    pass


@rename.command(name="function")
@binary_option
@click.argument("name_or_address")
@click.argument("new_name")
@click.pass_context
def rename_function(ctx, binary_name, name_or_address, new_name):
    """Rename a function."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.rename_function(binary_name, name_or_address, new_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@rename.command(name="variable")
@binary_option
@click.option("-f", "--function", "func_name", required=True, help="Function name or address.")
@click.argument("old_name")
@click.argument("new_name")
@click.pass_context
def rename_variable(ctx, binary_name, func_name, old_name, new_name):
    """Rename a local variable or parameter."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.rename_variable(binary_name, func_name, old_name, new_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
