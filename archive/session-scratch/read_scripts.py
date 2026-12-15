#!/usr/bin/env python3
import os

scripts_dir = 'src/sentrypi/.github/scripts' if os.path.exists('src/sentrypi/.github/scripts') else 'scripts'
if os.path.isdir(scripts_dir):
    files = os.listdir(scripts_dir)
    print(f"Scripts in {scripts_dir}:", files)
else:
    print(f"No {scripts_dir} directory")

# Also check .github/scripts
github_scripts = '.github/scripts'
if os.path.isdir(github_scripts):
    files = os.listdir(github_scripts)
    print(f"\n.github/scripts: ", files)
else:
    print(f"\nNo .github/scripts directory")