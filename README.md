# Linux Server Hardening

Automated security hardening for Ubuntu Server 24.04 LTS, aligned with CIS Benchmark recommendations and verified using Lynis.

## What this project does

A modular Bash script that applies baseline security controls to a fresh Ubuntu Server install. Covers SSH hardening, firewall configuration, password and account policies, audit logging, and disabling unnecessary services.

Each hardening control is a separate function with inline comments explaining what the change does and why it matters.

## Why I built this

Most junior infrastructure roles expect Linux security knowledge beyond "I've used Ubuntu." This project proves I can:

- Read a security benchmark (CIS) and translate it into working automation
- Write Bash that fails safely and is idempotent where possible
- Measure impact using an industry-standard auditing tool (Lynis)
- Document every decision so another engineer could extend this

## Lab environment

- Ubuntu Server 24.04.4 LTS
- VirtualBox 7.x, NAT + host-only networking
- All testing on a disposable VM

## Results

Lynis hardening index:

- Before: 62/100
- After: 75/100

Full Lynis reports in `/evidence/`.

## How to run

_To be documented once the script is complete._

## Status

In active development.
