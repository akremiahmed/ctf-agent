# CTF Agent — Local AI CTF Solver (Ollama, No API Key)

A fully local, AI-powered CTF (Capture The Flag) solving agent that runs on **Kali Linux** using **Ollama**. No cloud, no API keys — everything stays on your machine.

## Features

- **Agentic tool-calling loop** — the model decides which commands to run, reads output, and iterates until it finds the flag
- **5 built-in tools**: `run_command`, `read_file`, `write_file`, `decode_base64`, `encode_base64`
- **Full Kali toolset** — nmap, gobuster, sqlmap, john, hashcat, binwalk, steghide, strings, curl, python3, and anything else installed
- **Interactive REPL** — multi-turn conversation with the agent
- **One-shot mode** — pass a prompt directly from the command line
- **No API key required** — everything runs locally via Ollama

## Requirements

- **Kali Linux** (or any Linux with CTF tools installed)
- **Ollama** installed and a model pulled
- **Python 3.10+**

## Quick Setup

### 1. Install Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

### 2. Pull a model

```bash
# Default model — security/hacking focused:
ollama pull jimscard/blackhat-hacker:v2

# Alternative general-purpose models:
ollama pull llama3.1:8b
ollama pull mistral
```

### 3. Install Python dependencies

```bash
cd ~/ctf-agent
pip install -r requirements.txt
```

### 4. Run the agent

```bash
# Interactive mode (REPL) — uses jimscard/blackhat-hacker:v2 by default:
python3 ctf_agent.py

# One-shot mode:
python3 ctf_agent.py "Scan 10.10.10.1 and find open ports"

# Use a different model:
python3 ctf_agent.py --model llama3.1:8b

# Larger context window:
python3 ctf_agent.py --ctx 16384
```

## Usage Examples

### Web Recon
```
ctf> Enumerate subdomains for example.com, then check which are alive
```

### Binary / Forensics
```
ctf> Analyze the file ~/Downloads/challenge.bin — find hidden data
```

### Crypto
```
ctf> Decode this: VGhpcyBpcyBhIGZsYWc= — it might be multi-layered encoding
```

### Network
```
ctf> Scan 192.168.1.0/24 for open ports and identify services
```

### Steganography
```
ctf> Check if ~/image.png has hidden data using steghide and binwalk
```

## CLI Options

| Flag | Default | Description |
|------|---------|-------------|
| `--model` | `jimscard/blackhat-hacker:v2` | Ollama model to use |
| `--ctx` | `8192` | Context window size |
| `--max-iter` | `25` | Max tool-calling iterations per query |

## Project Structure

```
ctf-agent/
├── ctf_agent.py        # Main agent script (entry point)
├── tools.py            # Tool functions + Ollama JSON schema definitions
├── requirements.txt    # Python dependencies
└── README.md           # This file
```

## How It Works

1. You describe a CTF challenge (text, URL, file path, etc.)
2. The agent sends your prompt + tool definitions to the local LLM
3. The LLM decides which tool to call (e.g., `run_command("nmap -sV 10.10.10.1")`)
4. The agent executes the tool and feeds the output back to the LLM
5. The LLM reasons about the result and decides the next step
6. This loop continues until the flag is found or max iterations are reached

## Tips

- **Bigger models = better reasoning.** `llama3.1:70b` will outperform `8b` significantly on complex challenges.
- **Increase `--ctx`** if the model seems to forget context mid-solve.
- **Increase `--max-iter`** for complex multi-step challenges.
- **The agent has full shell access** — it can install packages, write scripts, run Python/Ruby exploits, etc.

## Safety Notice

This tool executes arbitrary shell commands as your current user. Only run it in isolated/lab environments (VMs, Docker, CTF labs). Never point it at production systems.
