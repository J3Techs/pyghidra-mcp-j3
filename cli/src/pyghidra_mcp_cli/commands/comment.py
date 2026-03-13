"""Comment commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    return click.option(
        "-b", "--binary", "binary_name", required=True,
        help="Binary name in the project.",
    )(func)


@click.command()
@binary_option
@click.argument("address")
@click.argument("comment_text")
@click.option("-t", "--type", "comment_type",
              type=click.Choice(["EOL", "PRE", "POST", "PLATE", "REPEATABLE"]),
              default="EOL", help="Comment type.")
@click.option("--function-comment", is_flag=True, help="Set as function-level comment.")
@click.pass_context
def comment(ctx, binary_name, address, comment_text, comment_type, function_comment):
    """Set a comment at an address or on a function."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.set_comment(
                binary_name, address, comment_text,
                comment_type=comment_type, function_comment=function_comment,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
