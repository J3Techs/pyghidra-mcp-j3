"""Write-bytes command for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.command(name="write-bytes")
@binary_option
@click.argument("address")
@click.argument("hex_data")
@click.option("--dry-run", is_flag=True, help="Preview changes without writing.")
@click.pass_context
def write_bytes_cmd(ctx, binary_name, address, hex_data, dry_run):
    """Write raw hex bytes to an address.

    Example: pyghidra-mcp-cli write-bytes -b mybin 0x401000 "90 90 90"
    """
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.write_bytes(binary_name, address, hex_data, dry_run=dry_run)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
