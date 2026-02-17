#!/usr/bin/env python3
"""
CTF Agent — Local AI-powered CTF solver using Ollama (no API key required).
Runs on Kali Linux with common CTF tools.

Usage:
    python3 ctf_agent.py                     # interactive mode
    python3 ctf_agent.py --model mistral     # pick a different model
    python3 ctf_agent.py --ctx 8192          # custom context window
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import textwrap
import time
from pathlib import Path

try:
    import ollama
except ImportError:
    print("[!] 'ollama' Python package not found. Install it with:")
    print("    pip install ollama")
    sys.exit(1)

from tools import TOOL_DEFINITIONS, run_command, read_file_content, write_file_content, decode_base64, encode_base64

# ─── Colours ────────────────────────────────────────────────────────────────
GREEN  = "\033[92m"
CYAN   = "\033[96m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ─── System Prompt ──────────────────────────────────────────────────────────
SYSTEM_PROMPT = textwrap.dedent("""\
You are an expert CTF (Capture The Flag) solving agent running on Kali Linux.
You have access to the full Kali Linux toolset through the tools provided.

## Available Tools
1. **run_command** — Execute any shell command and get stdout/stderr.
2. **read_file** — Read file contents (text or binary preview).
3. **write_file** — Write/create files on disk.
4. **decode_base64** — Decode a base64-encoded string.
5. **encode_base64** — Encode a string to base64.

## Your Workflow
1. **Understand** the challenge: read any provided files, URLs, descriptions.
2. **Enumerate & Recon**: use nmap, gobuster, nikto, subfinder, httpx, etc.
3. **Analyse**: use strings, file, binwalk, exiftool, foremost, steghide, etc.
4. **Exploit**: use sqlmap, hydra, john, hashcat, python scripts, pwntools, etc.
5. **Decode / Crack**: use cyberchef logic, openssl, base64, xxd, etc.
6. **Capture the flag**: look for flag patterns like flag{...}, CTF{...}, etc.

## Rules
- Call ONE tool at a time, wait for its output, then decide the next step.
- Think step-by-step. Explain your reasoning briefly before each tool call.
- If a command might take a long time, add a timeout or limit output.
- NEVER bruteforce endlessly — try smart wordlists and targeted attacks first.
- When you find the flag, clearly state it with: **FLAG: <flag_value>**
- If you are stuck after several attempts, summarise what you tried and ask the user for hints.
- Be careful with destructive commands. Prefer read-only recon first.
""")

# ─── Ollama Lifecycle ───────────────────────────────────────────────────────

def is_ollama_running() -> bool:
    """Check if ollama server is already running."""
    try:
        result = subprocess.run(
            ["pgrep", "-x", "ollama"],
            capture_output=True, timeout=5
        )
        return result.returncode == 0
    except Exception:
        return False


def start_ollama(context_window: int = 4096):
    """Start the Ollama server once if not already running."""
    if is_ollama_running():
        print(f"{GREEN}[+]{RESET} Ollama already running")
        return
    env = os.environ.copy()
    env["OLLAMA_CONTEXT_LENGTH"] = str(context_window)
    print(f"{GREEN}[+]{RESET} Starting Ollama (context={context_window})...")
    subprocess.Popen(
        ["ollama", "serve"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    # Wait for the server to be ready
    for _ in range(15):
        time.sleep(1)
        if is_ollama_running():
            print(f"{GREEN}[+]{RESET} Ollama server ready")
            return
    print(f"{YELLOW}[!]{RESET} Ollama may not have started — continuing anyway")


def stop_ollama():
    """Gracefully stop the Ollama server."""
    subprocess.run(["pkill", "-f", "ollama serve"], capture_output=True)
    print(f"{GREEN}[+]{RESET} Ollama stopped")


# ─── Tool Dispatch ──────────────────────────────────────────────────────────

TOOL_FUNCTIONS = {
    "run_command":      run_command,
    "read_file":        read_file_content,
    "write_file":       write_file_content,
    "decode_base64":    decode_base64,
    "encode_base64":    encode_base64,
}


def handle_tool_calls(tool_calls: list) -> list[dict]:
    """Execute tool calls from the model and return tool-role messages."""
    results = []
    for tc in tool_calls:
        name = tc.function.name
        args = tc.function.arguments
        func = TOOL_FUNCTIONS.get(name)

        print(f"\n{CYAN}[Tool]{RESET} {BOLD}{name}{RESET}({json.dumps(args, ensure_ascii=False)})")

        if func is None:
            output = f"Error: unknown tool '{name}'"
        else:
            try:
                output = func(**args)
            except Exception as exc:
                output = f"Error executing {name}: {exc}"

        # Truncate very long output to avoid blowing up context
        max_len = 12_000
        if len(output) > max_len:
            output = output[:max_len] + f"\n\n... [truncated — {len(output)} chars total]"

        print(f"{YELLOW}[Output]{RESET} {output[:500]}{'...' if len(output) > 500 else ''}")

        results.append({
            "role": "tool",
            "content": output,
        })
    return results


# ─── Agent Loop ─────────────────────────────────────────────────────────────

def agent_loop(model: str, user_input: str, max_iterations: int = 25):
    """
    Main agentic loop:
      1. Send messages to the model.
      2. If the model returns tool_calls → execute them, feed results back.
      3. Repeat until the model produces a final text answer or we hit max iterations.
    """
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user",   "content": user_input},
    ]

    for iteration in range(1, max_iterations + 1):
        print(f"\n{'─'*60}")
        print(f"{GREEN}[Iteration {iteration}/{max_iterations}]{RESET}")

        try:
            response = ollama.chat(
                model=model,
                messages=messages,
                tools=TOOL_DEFINITIONS,
                options={"num_ctx": 4096},
            )
        except Exception as exc:
            print(f"{RED}[!] Ollama error: {exc}{RESET}")
            break

        msg = response.message

        # If the model produced text, print it
        if msg.content:
            print(f"\n{BOLD}[Agent]{RESET} {msg.content}")

        # Append assistant message to history
        messages.append(msg)

        # If no tool calls, the model is done
        if not msg.tool_calls:
            print(f"\n{GREEN}[Done]{RESET} Agent finished.")
            break

        # Execute tool calls and feed results back
        tool_results = handle_tool_calls(msg.tool_calls)
        messages.extend(tool_results)
    else:
        print(f"\n{YELLOW}[!] Max iterations reached.{RESET}")

    return messages


# ─── Interactive REPL ───────────────────────────────────────────────────────

def interactive(model: str, ctx: int):
    """Run the agent in interactive mode (multi-turn REPL)."""
    print(f"""
{BOLD}{'='*60}
   CTF Agent — Ollama ({model}) — Kali Linux
{'='*60}{RESET}
Type a challenge description, paste a URL, or describe what
you need. Type {BOLD}quit{RESET} or {BOLD}exit{RESET} to stop.
""")

    start_ollama(ctx)

    while True:
        try:
            user_input = input(f"\n{BOLD}{GREEN}ctf>{RESET} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break

        if not user_input:
            continue
        if user_input.lower() in ("quit", "exit", "q"):
            break

        agent_loop(model, user_input)

    stop_ollama()
    print("Goodbye!")


# ─── CLI ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Local CTF solving agent (Ollama)")
    parser.add_argument("--model", default="jimscard/blackhat-hacker:v2",
                        help="Ollama model name (default: jimscard/blackhat-hacker:v2)")
    parser.add_argument("--ctx", type=int, default=8192,
                        help="Context window size (default: 8192)")
    parser.add_argument("--max-iter", type=int, default=25,
                        help="Max agent iterations per query (default: 25)")
    parser.add_argument("prompt", nargs="*",
                        help="Optional one-shot prompt (otherwise interactive)")
    args = parser.parse_args()

    if args.prompt:
        start_ollama(args.ctx)
        agent_loop(args.model, " ".join(args.prompt), args.max_iter)
        stop_ollama()
    else:
        interactive(args.model, args.ctx)


if __name__ == "__main__":
    # Gracefully handle Ctrl+C
    signal.signal(signal.SIGINT, lambda *_: (print("\nInterrupted."), sys.exit(0)))
    main()
