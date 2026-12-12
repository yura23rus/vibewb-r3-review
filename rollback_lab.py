#!/usr/bin/env python3
"""Run the real, opt-in rollback scenarios; no parallel manager implementation."""
import os
import unittest

if __name__ == '__main__':
    if os.environ.get('SECTION6_USER_TESTS') != '1':
        raise SystemExit('set SECTION6_USER_TESTS=1 in the disposable fixture environment')
    unittest.main(module='test_section6a_recovery')