"""ti-mcp-feedback: where a human confirms, refuses or removes analyst feedback.

This is deliberately not an MCP tool. Text in an alert can try to make an LLM
allowlist an attacker, so the last step stays outside the reach of the client.
"""

import argparse
import sqlite3
import sys

from ti_mcp.config import load_settings_or_exit
from ti_mcp.domain.models import Feedback, FeedbackKind, FeedbackStatus
from ti_mcp.storage.feedback import SQLiteFeedback


def _visible(text: str) -> str:
    """Show hidden characters as codes: a value must not disguise itself on screen."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in text)


def _describe(entry: Feedback) -> str:
    effect = (
        "Allowlist: the risk is always low"
        if entry.kind == FeedbackKind.ALLOWLIST
        else f"False positive: ignore the reports from {', '.join(entry.dismissed_sources)}"
    )
    return (
        f"[{entry.id}] {entry.indicator.type.value} {_visible(entry.indicator.value)}\n"
        f"    {effect}\n"
        f"    Reason given: {_visible(entry.reason)}\n"
        f"    Requested: {entry.requested_at:%Y-%m-%d %H:%M} UTC"
    )


def review(store: SQLiteFeedback) -> None:
    pending = [entry for entry in store.all() if entry.status == FeedbackStatus.PENDING]
    if not pending:
        print("Nothing to confirm.")
    for entry in pending:
        print(_describe(entry))
        answer = input("    Confirm? [y = yes, n = refuse and delete, Enter = decide later] ")
        match answer.strip().lower():
            case "y" | "yes":
                done = store.confirm(entry.id)
                print("    Confirmed." if done else "    Changed meanwhile: run the review again.")
            case "n" | "no":
                store.delete(entry.id)
                print("    Refused.")
            case _:
                print("    Left pending.")


def main(arguments: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="ti-mcp-feedback", description="Review the analyst feedback requested through MCP."
    )
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--list", action="store_true", help="show confirmed feedback")
    group.add_argument("--remove", type=int, metavar="ID", help="delete one entry")
    options = parser.parse_args(arguments)
    store = SQLiteFeedback(load_settings_or_exit().feedback_path)
    try:
        if options.list:
            confirmed = [e for e in store.all() if e.status == FeedbackStatus.CONFIRMED]
            print("\n".join(map(_describe, confirmed)) or "No confirmed feedback.")
        elif options.remove is not None:
            print("Removed." if store.delete(options.remove) else "No entry has this id.")
        elif not sys.stdin.isatty():
            print("Run this command in a terminal: a person must answer.", file=sys.stderr)
            raise SystemExit(1)
        else:
            review(store)
    except (EOFError, KeyboardInterrupt):
        print("\nStopped. The remaining entries are still pending.")
    except (sqlite3.Error, OSError) as exc:
        print(f"Feedback storage failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
