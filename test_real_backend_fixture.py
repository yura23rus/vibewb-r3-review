#!/usr/bin/env python3
"""Run the incremental recovery scenario using the common real-manager fixture."""

import os
import unittest
from unittest.mock import patch

import target_systemd as target
from test_section6a_recovery import UserCtl


class FixtureCtl(UserCtl):
    """Mapped child-only transport for the isolated exit-status check."""

    def action(self, op, unit):
        with patch.object(target, '_require_qualified_scope'):
            return super().action(op, unit)

    def reload(self):
        with patch.object(target, '_require_qualified_scope'):
            return super().reload()


if __name__ == '__main__':
    if os.environ.get('SECTION6_USER_TESTS') != '1':
        raise SystemExit('set SECTION6_USER_TESTS=1 in the disposable fixture environment')
    unittest.main(module='test_section6a_recovery', defaultTest='RecoveryE2E.test_incremental_backup')