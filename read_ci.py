#!/usr/bin/env python3
import os

with open('.github/workflows/ci.yml', 'r') as f:
    content = f.read()
print("=== CI.WORKFLOW ===")
print(content)