"""Prototype commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.command(name="set-prototype")
@binary_option
@click.argument("name_or_address")
@click.argument("prototype")
@click.pass_context
def set_prototype(ctx, binary_name, name_or_address, prototype):
    """Set a function's C-style prototype.

    Example: pyghidra-mcp-cli set-prototype -b mybin main "int main(int argc, char **argv)"
    """
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.set_function_prototype(binary_name, name_or_address, prototype)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
