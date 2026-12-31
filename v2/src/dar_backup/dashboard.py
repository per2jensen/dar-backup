#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""
dar-backup-dashboard  —  start Datasette and open the metrics dashboard.

Usage:
    dar-backup-dashboard
    dar-backup-dashboard --view restore-tests
    dar-backup-dashboard --view verify-archive
    dar-backup-dashboard --db ~/dar-backup/dar-backup-metrics.db
    dar-backup-dashboard --db ~/dar-backup/dar-backup-metrics.db --port 8002

Config file resolution (same precedence as dar-backup):
    1. -c / --config-file CLI option
    2. DAR_BACKUP_CONFIG_FILE environment variable
    3. Default: ~/.config/dar-backup/dar-backup.conf

The metrics db path is read from METRICS_DB_PATH in the [MISC] section of
the config file, unless --db is given explicitly.

Datasette is an optional dependency. Install it with:
    pip install dar-backup[dashboard]
"""

import argparse
import importlib.resources
import os
import socket
import subprocess
import sys
import time
import urllib.parse
import webbrowser

from dar_backup import __about__ as about
from dar_backup.environment import AppEnvironment, build_child_environment


DEFAULT_PORT    = 8001
DEFAULT_CONFIG  = "~/.config/dar-backup/dar-backup.conf"
STARTUP_TIMEOUT = 30   # seconds to wait for Datasette to become ready

# Maximum time the browser waits for one dashboard request to Datasette,
# including JSON transfer and parsing. Raise this when large queries against a
# SQLite database on slow or networked storage legitimately take longer.
# Must be a positive integer no greater than the browser timer maximum.
DASHBOARD_QUERY_TIMEOUT_MS = 15_000

# Datasette's server-side SQL execution limit, in milliseconds. Datasette
# interrupts SQL work that exceeds this value. For large databases or network
# filesystems you may raise it, but keep it lower than
# DASHBOARD_QUERY_TIMEOUT_MS so Datasette can return its structured query-timeout
# response before the browser aborts the request.
DATASETTE_SQL_TIME_LIMIT_MS = 1_000

DASHBOARD_PAGES: dict[str, str] = {
    "overview": "dashboard.html",
    "restore-tests": "restore-tests.html",
    "verify-archive": "verify-archive.html",
}


def validate_timeout_settings(
    query_timeout_ms: int,
    sql_time_limit_ms: int,
) -> str | None:
    """Validate dashboard timeout settings and report a configuration warning.

    Args:
        query_timeout_ms: Browser request timeout in milliseconds.
        sql_time_limit_ms: Datasette SQL execution limit in milliseconds.

    Returns:
        A warning message when the SQL limit is not lower than the browser
        request timeout, otherwise ``None``.

    Raises:
        ValueError: If either value is not a positive integer or the browser
            timeout exceeds the JavaScript timer maximum.
    """
    if (
        isinstance(query_timeout_ms, bool)
        or not isinstance(query_timeout_ms, int)
        or query_timeout_ms <= 0
        or query_timeout_ms > 2_147_483_647
    ):
        raise ValueError(
            "DASHBOARD_QUERY_TIMEOUT_MS must be an integer from 1 through 2147483647"
        )
    if (
        isinstance(sql_time_limit_ms, bool)
        or not isinstance(sql_time_limit_ms, int)
        or sql_time_limit_ms <= 0
    ):
        raise ValueError("DATASETTE_SQL_TIME_LIMIT_MS must be a positive integer")

    if sql_time_limit_ms >= query_timeout_ms:
        return (
            "Warning: DATASETTE_SQL_TIME_LIMIT_MS "
            f"({sql_time_limit_ms} ms) is not lower than "
            f"DASHBOARD_QUERY_TIMEOUT_MS ({query_timeout_ms} ms); "
            "the browser may abort before Datasette can return its query-timeout response."
        )
    return None


def find_free_port(preferred: int) -> int:
    """Return preferred port if free, otherwise find a nearby free one."""
    for port in [preferred] + list(range(preferred + 1, preferred + 20)):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    raise RuntimeError(f"Could not find a free port near {preferred}")


def wait_for_datasette(port: int, timeout: int = STARTUP_TIMEOUT) -> bool:
    """Poll until Datasette responds on /-/versions or timeout."""
    import urllib.request
    deadline = time.time() + timeout
    last_dot = time.time()
    print("Waiting for Datasette", end="", flush=True)
    while time.time() < deadline:
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{port}/-/versions", timeout=1
            )
            print(" ready.", flush=True)
            return True
        except Exception:  # noqa: BLE001 — expected transient failure while polling; terminal timeout is already reported below
            time.sleep(0.3)
            if time.time() - last_dot >= 1.0:
                print(".", end="", flush=True)
                last_dot = time.time()
    print(" timed out.", flush=True)
    return False


def resolve_config_file(cli_config: str | None) -> str:
    """
    Resolve config file path using the same precedence as dar-backup:
      1. -c / --config-file CLI option
      2. DAR_BACKUP_CONFIG_FILE environment variable
      3. Default: ~/.config/dar-backup/dar-backup.conf
    """
    env_cf = AppEnvironment.from_environ().config_file
    env_cf = env_cf.strip() if env_cf else None
    cli_cf = cli_config.strip() if cli_config else None
    raw    = cli_cf or env_cf or DEFAULT_CONFIG
    return os.path.expandvars(os.path.expanduser(raw))


def resolve_db_path(arg_db: str | None, config_file: str) -> str:
    """
    Return db path from --db arg (highest priority), or read
    METRICS_DB_PATH from the dar-backup config file.
    """
    if arg_db:
        return os.path.expandvars(os.path.expanduser(arg_db))

    if os.path.isfile(config_file) and os.access(config_file, os.R_OK):
        try:
            from dar_backup.config_settings import ConfigSettings  # type: ignore
            cfg = ConfigSettings(config_file)
            db = cfg.metrics_db_path   # already expanded by ConfigSettings.__post_init__
            if db:
                return db
        except Exception as e:  # noqa: BLE001 — logs with context (print) and falls back to a safe default
            print(
                f"Warning: could not parse config file '{config_file}': {e}",
                file=sys.stderr,
            )

    return ""


def get_dashboard_html_path(view: str = "overview") -> str:
    """Return the absolute path to a bundled dashboard page.

    Args:
        view: Dashboard view name from DASHBOARD_PAGES.

    Returns:
        Absolute path to the selected bundled HTML file.

    Raises:
        ValueError: If the requested view name is unknown.
    """
    filename = DASHBOARD_PAGES.get(view)
    if filename is None:
        raise ValueError(f"Unknown dashboard view: {view}")
    ref = importlib.resources.files("dar_backup.data").joinpath(filename)
    with importlib.resources.as_file(ref) as p:
        return str(p)


def get_datasette_path() -> str:
    """Return full path to datasette in the same venv as this script."""
    import shutil
    # Prefer the datasette sitting next to the current Python interpreter
    # so we use the venv installation rather than any system one.
    candidate = os.path.join(os.path.dirname(sys.executable), "datasette")
    if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
        return candidate
    # Fall back to PATH resolution
    found = shutil.which("datasette")
    return found or ""


def check_datasette_installed() -> bool:
    return bool(get_datasette_path())


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="dar-backup-dashboard",
        description="Start Datasette and open the dar-backup metrics dashboard.",
    )
    parser.add_argument(
        "--db",
        default=None,
        metavar="PATH",
        help="Path to the metrics SQLite database. "
             "Overrides METRICS_DB_PATH from the config file.",
    )
    parser.add_argument(
        "-c", "--config-file",
        default=None,
        metavar="PATH",
        help=f"Path to dar-backup.conf "
             f"(default: $DAR_BACKUP_CONFIG_FILE or {DEFAULT_CONFIG})",
    )
    parser.add_argument(
        "--port",
        default=DEFAULT_PORT,
        type=int,
        metavar="PORT",
        help=f"Preferred Datasette port (default: {DEFAULT_PORT}). "
             "A nearby free port is used automatically if this one is taken.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Start Datasette but do not open a browser window.",
    )
    parser.add_argument(
        "--view",
        choices=tuple(DASHBOARD_PAGES),
        default="overview",
        help="Bundled dashboard page to open (default: overview).",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"%(prog)s version {about.__version__}, GPL-3.0-or-later",
    )
    args = parser.parse_args()

    try:
        timeout_warning = validate_timeout_settings(
            DASHBOARD_QUERY_TIMEOUT_MS,
            DATASETTE_SQL_TIME_LIMIT_MS,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
    if timeout_warning:
        print(timeout_warning, file=sys.stderr)

    # Check datasette is available
    if not check_datasette_installed():
        print(
            "Error: datasette is not installed.\n"
            "Install it with:  pip install dar-backup[dashboard]",
            file=sys.stderr,
        )
        sys.exit(1)

    # Resolve config file  (CLI > env var > default)
    config_file = resolve_config_file(args.config_file)

    # Resolve db path  (--db > METRICS_DB_PATH in config)
    db_path = resolve_db_path(args.db, config_file)
    if not db_path:
        print(
            "Error: metrics database path not found.\n"
            f"  Config file checked: {config_file}\n"
            "  Either set METRICS_DB_PATH in [MISC] in your dar-backup config,\n"
            "  or pass the path explicitly:  dar-backup-dashboard --db /path/to/metrics.db",
            file=sys.stderr,
        )
        sys.exit(1)

    if not os.path.exists(db_path):
        print(
            f"Error: database file not found: {db_path}\n"
            "Run at least one backup with METRICS_DB_PATH configured to create it.",
            file=sys.stderr,
        )
        sys.exit(1)

    db_path = os.path.realpath(db_path)
    try:
        from dar_backup.util import ensure_metrics_db
        ensure_metrics_db(db_path)
    except Exception as e:  # noqa: BLE001 — CLI boundary reports the database path and exits
        print(f"Error: could not prepare metrics database '{db_path}': {e}", file=sys.stderr)
        sys.exit(1)

    print(f"dar-backup-dashboard version {about.__version__}, GPL-3.0-or-later")
    print(f"Metrics database: {db_path}")

    # Resolve the bundled HTML file
    try:
        html_path = get_dashboard_html_path(args.view)
    except Exception as e:  # noqa: BLE001 — logs with context (print) and exits
        print(
            f"Error: could not locate dashboard page '{DASHBOARD_PAGES[args.view]}': {e}",
            file=sys.stderr,
        )
        sys.exit(1)

    # Find a free port
    try:
        port = find_free_port(args.port)
    except RuntimeError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    if port != args.port:
        print(f"Port {args.port} is in use — using port {port} instead.")

    # Start Datasette, serving the dashboard HTML via --static so we can
    # open it as a plain http:// URL - avoiding all file:// browser quirks.
    html_dir = os.path.dirname(html_path)
    print(f"Starting Datasette on http://127.0.0.1:{port} \u2026")
    datasette_bin = get_datasette_path()
    try:
        ds = subprocess.Popen(  # noqa: S603 — datasette_bin resolved via get_datasette_path(); db_path/html_dir are local paths, not shell input
            [datasette_bin, db_path, "-p", str(port),
             "--setting", "sql_time_limit_ms", str(DATASETTE_SQL_TIME_LIMIT_MS),
             "--static", f"dashboard:{html_dir}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=build_child_environment(),
        )
    except FileNotFoundError:
        print("Error: datasette binary not found.", file=sys.stderr)
        sys.exit(1)

    # Wait for Datasette to be ready
    ready = wait_for_datasette(port)
    if not ready:
        if ds.poll() is not None:
            print(
                f"Error: Datasette process exited with code {ds.poll()} before becoming ready.\n"
                "Check that datasette is correctly installed and the database file is valid.",
                file=sys.stderr,
            )
            sys.exit(1)
        # Process is alive but slow \u2014 proceed with a warning
        print(
            f"Warning: Datasette did not respond within {STARTUP_TIMEOUT}s "
            "\u2014 opening browser anyway.",
            file=sys.stderr,
        )

    ds_base = f"http://127.0.0.1:{port}"
    database_name = os.path.splitext(os.path.basename(db_path))[0]
    dashboard_query = urllib.parse.urlencode(
        {
            "database": database_name,
            "query_timeout_ms": str(DASHBOARD_QUERY_TIMEOUT_MS),
        }
    )
    dashboard_url = (
        f"{ds_base}/dashboard/{DASHBOARD_PAGES[args.view]}?{dashboard_query}"
    )

    if not args.no_browser:
        print("Opening dashboard …")
        webbrowser.open(dashboard_url)
    else:
        print(f"Dashboard: {dashboard_url}")
        print(f"Datasette: {ds_base}")

    print("Press Ctrl+C to stop Datasette.")

    try:
        ds.wait()
    except KeyboardInterrupt:
        print("\nShutting down Datasette …")
        ds.terminate()
        try:
            ds.wait(timeout=5)
        except subprocess.TimeoutExpired:
            ds.kill()
    sys.exit(0)


if __name__ == "__main__":
    main()
