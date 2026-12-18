# AGENTS.md

Guidelines for AI coding agents and contributors working in `pc-bridge-mcp-template`.

## Repository Purpose

Sanitized public template of `pc-bridge-mcp` — a read-first, `#![forbid(unsafe_code)]` Rust Streamable HTTP MCP server for local PC, Android (ADB), Home Assistant, and Tier 1 `agent-hub` operations.

## Tier 0 Sanitization Rules (Mandatory)

This is a **public template repository**. Never commit:

- Personal domains, private hostnames, Tailscale/LAN IPs, or personal usernames/paths (e.g., `/home/<real-user>`)
- Bearer tokens, Home Assistant tokens, ntfy topics, or `.env` files (use `.env.example` with placeholders only)
- `self-hosted` GitHub Actions runners in `.github/workflows/` (public templates must run on GitHub-hosted runners)

## Upstream Sync & Drift Prevention

- Upstream private source: `Seduce0068/pc-bridge-mcp` (synced via `public-sync`).
- Keep `README.md` architecture/tool tables and `.env.example` aligned with `src/tools.rs` and `src/security.rs`.
- Keep reusable workflow references in `.github/workflows/*.yml` pinned to full 40-char commit SHAs of `Seduce0068/workflows`.

## Verification Before Opening a PR

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
betterleaks dir .
```
