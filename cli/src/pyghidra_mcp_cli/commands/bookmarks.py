"""Bookmark commands for pyghidra-mcp CLI."""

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
def bookmarks() -> None:
    """List, add, and delete bookmarks."""
    pass


@bookmarks.command(name="list")
@binary_option
@click.option("-t", "--type", "bm_type", default=None, help="Filter by bookmark type.")
@click.option("-o", "--offset", type=int, default=0, help="Offset.")
@click.option("-l", "--limit", type=int, default=100, help="Limit.")
@click.pass_context
def list_bookmarks(ctx, binary_name, bm_type, offset, limit):
    """List bookmarks."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.list_bookmarks(
                binary_name, bookmark_type=bm_type, offset=offset, limit=limit,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@bookmarks.command(name="add")
@binary_option
@click.argument("address")
@click.option("-t", "--type", "bm_type", default="Note", help="Bookmark type.")
@click.option("-c", "--category", default="", help="Category.")
@click.option("--comment", "comment_text", default="", help="Comment.")
@click.pass_context
def add_bookmark(ctx, binary_name, address, bm_type, category, comment_text):
    """Add a bookmark at an address."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.add_bookmark(
                binary_name, address, bookmark_type=bm_type, category=category, comment=comment_text,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@bookmarks.command(name="delete")
@binary_option
@click.argument("address")
@click.option("-t", "--type", "bm_type", default="Note", help="Bookmark type.")
@click.option("-c", "--category", default="", help="Category.")
@click.pass_context
def del_bookmark(ctx, binary_name, address, bm_type, category):
    """Delete a bookmark at an address."""
    client = PyGhidraMcpClient(host=ctx.obj["HOST"], port=ctx.obj["PORT"])

    async def run():
        async with client:
            result = await client.delete_bookmark(
                binary_name, address, bookmark_type=bm_type, category=category,
            )
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async
        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
