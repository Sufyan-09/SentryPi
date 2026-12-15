#!/usr/bin/env python3
import os

workflows_dir = os.path.join('.', '.github', 'workflows')
if os.path.isdir(workflows_dir):
    files = [f for f in os.listdir(workflows_dir) if f.endswith('.yml') or f.endswith('.yaml')]
    print("Workflow files:", files)
else:
    print("No .github/workflows directory")

# Also check pyproject.toml and requirements
with open('pyproject.toml', 'r') as f:
    content = f.read()
    # Extract relevant sections
    import re
    # Check for project config
    print("\npyproject.toml contents (key sections):")
    print(content[:2000])