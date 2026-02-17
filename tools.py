"""
Tools module — defines the tool functions and their Ollama JSON-schema
definitions for the CTF agent.
"""

import base64
import os
import subprocess
from pathlib import Path

# ─── Tool Functions ─────────────────────────────────────────────────────────

def run_command(cmd: str, timeout: int = 120) -> str:
    """
    Execute a shell command and return combined stdout + stderr.
    Commands are killed after `timeout` seconds to avoid hangs.
    """
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=os.path.expanduser("~"),
        )
        output = ""
        if result.stdout:
            output += result.stdout
        if result.stderr:
            output += ("\n[stderr]\n" + result.stderr) if output else result.stderr
        if not output.strip():
            output = f"(command exited with code {result.returncode}, no output)"
        return output
    except subprocess.TimeoutExpired:
        return f"Error: command timed out after {timeout}s — try adding flags to limit scope."
    except Exception as exc:
        return f"Error: {exc}"


def read_file_content(path: str, max_bytes: int = 10_000) -> str:
    """
    Read a file's contents (up to max_bytes). For binary files, returns a
    hex preview so the model can inspect magic bytes, etc.
    """
    try:
        p = Path(path).expanduser().resolve()
        if not p.exists():
            return f"Error: '{path}' does not exist."
        if not p.is_file():
            return f"Error: '{path}' is not a regular file."

        raw = p.read_bytes()[:max_bytes]

        # Try UTF-8 first
        try:
            text = raw.decode("utf-8")
            return text
        except UnicodeDecodeError:
            pass

        # Try latin-1 for text-like binaries
        try:
            text = raw.decode("latin-1")
            # If it looks mostly printable, return as text
            printable_ratio = sum(c.isprintable() or c in "\n\r\t" for c in text) / max(len(text), 1)
            if printable_ratio > 0.8:
                return text
        except Exception:
            pass

        # Fall back to hex dump
        hex_lines = []
        for i in range(0, min(len(raw), 512), 16):
            chunk = raw[i:i+16]
            hex_part = " ".join(f"{b:02x}" for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            hex_lines.append(f"{i:08x}  {hex_part:<48}  {ascii_part}")
        return f"[Binary file — {len(raw)} bytes, showing hex preview]\n" + "\n".join(hex_lines)

    except Exception as exc:
        return f"Error reading file: {exc}"


def write_file_content(path: str, content: str) -> str:
    """Write content to a file, creating parent directories as needed."""
    try:
        p = Path(path).expanduser().resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return f"OK — wrote {len(content)} bytes to {p}"
    except Exception as exc:
        return f"Error writing file: {exc}"


def decode_base64(data: str) -> str:
    """Decode a base64-encoded string."""
    try:
        decoded = base64.b64decode(data)
        try:
            return decoded.decode("utf-8")
        except UnicodeDecodeError:
            return decoded.decode("latin-1")
    except Exception as exc:
        return f"Error decoding base64: {exc}"


def encode_base64(data: str) -> str:
    """Encode a string to base64."""
    try:
        return base64.b64encode(data.encode("utf-8")).decode("utf-8")
    except Exception as exc:
        return f"Error encoding base64: {exc}"


# ─── Ollama Tool Definitions (JSON Schema) ──────────────────────────────────
#
# These follow the Ollama tool-calling format.
# See: https://github.com/ollama/ollama/blob/main/docs/api.md

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "run_command",
            "description": (
                "Execute a shell command on the Kali Linux system. "
                "Returns stdout and stderr. Use for running any CLI tool: "
                "nmap, gobuster, sqlmap, john, hashcat, strings, file, "
                "binwalk, steghide, python3, curl, wget, etc. "
                "The command runs with a default timeout of 120 seconds."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "cmd": {
                        "type": "string",
                        "description": "The full shell command to execute.",
                    },
                    "timeout": {
                        "type": "integer",
                        "description": "Timeout in seconds (default 120). Increase for long-running scans.",
                    },
                },
                "required": ["cmd"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "Read file contents from the local filesystem. "
                "Handles text and binary files (shows hex preview for binaries). "
                "Useful for inspecting challenge files, downloaded data, and tool output."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Absolute or relative path to the file to read.",
                    },
                    "max_bytes": {
                        "type": "integer",
                        "description": "Maximum bytes to read (default 10000).",
                    },
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": (
                "Write content to a file on disk. Creates parent directories if needed. "
                "Useful for saving exploit scripts, wordlists, or decoded data."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Path where the file should be written.",
                    },
                    "content": {
                        "type": "string",
                        "description": "The text content to write.",
                    },
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "decode_base64",
            "description": "Decode a base64-encoded string and return the result.",
            "parameters": {
                "type": "object",
                "properties": {
                    "data": {
                        "type": "string",
                        "description": "The base64-encoded string to decode.",
                    },
                },
                "required": ["data"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "encode_base64",
            "description": "Encode a string to base64.",
            "parameters": {
                "type": "object",
                "properties": {
                    "data": {
                        "type": "string",
                        "description": "The string to encode.",
                    },
                },
                "required": ["data"],
            },
        },
    },
]
