#!/usr/bin/env python3
from enum import StrEnum

class TestSeverity(str, StrEnum):
    INFO = 'info'
    LOW = 'low'
    HIGH = 'high'

print('TestSeverity:', TestSeverity)
print('TestSeverity.INFO:', TestSeverity.INFO)
print('TestSeverity.INFO.value:', TestSeverity.INFO.value)
print('str(TestSeverity.INFO):', str(TestSeverity.INFO))
print('TestSeverity.INFO == "info":', TestSeverity.INFO == 'info')

# Test the rank property approach
class TestSeverity2(str, StrEnum):
    INFO = 0
    LOW = 1
    HIGH = 2

print()
print('TestSeverity2:', TestSeverity2)