#!/bin/bash
set -euo pipefail
npm install -g --silent @anthropic-ai/claude-code
mkdir -p /home/user/.claude
ln -sfn .claude/.claude.json /home/user/.claude.json
chown -h 1000:1000 /home/user/.claude.json
chown 1000:1000 /home/user/.claude
