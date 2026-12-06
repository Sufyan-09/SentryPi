#!/usr/bin/env python3
with open('tests/integration/test_pipeline.py', 'r') as f:
    content = f.read()

# Find the TestScenarioReplay class
idx = content.find('class TestScenarioReplay')
if idx >= 0:
    print('=== TestScenarioReplay class ===')
    print(content[idx:idx+5000])
else:
    print('TestScenarioReplay class not found')