"""List commands for pyghidra-mcp CLI."""

import asyncio

import click

from ..client import PyGhidraMcpClient
from ..utils import format_output, handle_command_error


def binary_option(func):
    """Common --binary option for commands that target a specific binary."""
    return click.option(
        "-b",
        "--binary",
        "binary_name",
        required=True,
        help="Binary name in the project (use 'list binaries' to see available binaries).",
    )(func)


@click.group()
def list_cmd() -> None:
    """List binaries, functions, imports, exports."""
    pass


@list_cmd.command(name="binaries")
@click.pass_context
def list_binaries(ctx: click.Context) -> None:
    """List all binaries in the project."""

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.list_project_binaries()
            programs = result.get("programs", [])
            if programs:
                click.echo("Available binaries:")
                for prog in programs:
                    name = prog.get("name", "unknown")
                    click.echo(f"  - {name}")
            else:
                click.echo("No binaries found in project.")

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@list_cmd.command(name="imports")
@binary_option
@click.option("-q", "--query", default=".*", help="Filter imports by regex pattern (default: .*).")
@click.option("-o", "--offset", type=int, default=0, help="Offset for pagination.")
@click.option("-l", "--limit", type=int, default=25, help="Maximum results to return.")
@click.pass_context
def list_imports(ctx: click.Context, binary_name: str, query: str, offset: int, limit: int) -> None:
    """List imported functions in a binary."""

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.list_imports(binary_name, query=query, offset=offset, limit=limit)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@list_cmd.command(name="exports")
@binary_option
@click.option("-q", "--query", default=".*", help="Filter exports by regex pattern (default: .*).")
@click.option("-o", "--offset", type=int, default=0, help="Offset for pagination.")
@click.option("-l", "--limit", type=int, default=25, help="Maximum results to return.")
@click.pass_context
def list_exports(ctx: click.Context, binary_name: str, query: str, offset: int, limit: int) -> None:
    """List exported functions in a binary."""

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.list_exports(binary_name, query=query, offset=offset, limit=limit)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)


@list_cmd.command(name="functions")
@binary_option
@click.option("-q", "--query", default=None, help="Filter by name.")
@click.option("-m", "--mode", type=click.Choice(["substring", "wildcard", "regex"]),
              default="substring", help="Match mode.")
@click.option("-o", "--offset", type=int, default=0, help="Offset for pagination.")
@click.option("-l", "--limit", type=int, default=100, help="Maximum results to return.")
@click.option("--thunks/--no-thunks", default=False, help="Include thunk functions.")
@click.option("--externals/--no-externals", default=False, help="Include external functions.")
@click.pass_context
def list_functions_cmd(ctx: click.Context, binary_name: str, query: str | None,
                       mode: str, offset: int, limit: int, thunks: bool, externals: bool) -> None:
    """List functions in a binary with optional filtering."""

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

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


@list_cmd.command(name="segments")
@binary_option
@click.pass_context
def list_segments_cmd(ctx: click.Context, binary_name: str) -> None:
    """List memory segments in a binary."""

    client = PyGhidraMcpClient(
        host=ctx.obj["HOST"],
        port=ctx.obj["PORT"],
    )

    async def run():
        async with client:
            result = await client.list_segments(binary_name)
            format_output(result, ctx.obj["OUTPUT_FORMAT"], ctx.obj["VERBOSE"])

    try:
        from ..utils import run_async

        run_async(run())
    except (asyncio.exceptions.CancelledError, Exception) as e:
        handle_command_error(e, ctx)
