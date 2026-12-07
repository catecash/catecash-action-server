# Developer onboarding: catecash-action-server

## Start here

This repository contains the operator action service. Start with [README](README.md) for the current behavior and operating instructions. Read any local `AGENTS.md`, `CONTRIBUTING.md`, `CODEX.md`, and security guidance before changing code. This workspace contains independent Git repositories; run Git commands inside this repository.

Use the container workflow in [README](README.md) and [compose.yaml](compose.yaml); review host and Unix socket requirements before starting.

## Shared development workflow

Follow the [Catecash development workflow](https://github.com/catecash/.github/blob/main/docs/DEVELOPMENT_WORKFLOW.md) for project item selection, solution and step planning, parallel work, verification, pushes, and status updates. Apply the repository-specific checks and release instructions below.

## Local verification

`python3 -m unittest -v`

## Naming conventions

Use `snake_case` for Python modules, functions, variables, and test files; `PascalCase` for classes; and `UPPER_SNAKE_CASE` for constants. Follow PEP 8 and any existing formatter. Name tests for the behavior they protect.

## Review and release

Review every new action for authentication, host targeting, input bounds, and rollback. Treat firewall and reboot operations as privileged.
