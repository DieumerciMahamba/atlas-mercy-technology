import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import app


class InstallerLifecycleTests(unittest.TestCase):
    def test_no_runtime_is_already_stopped(self):
        with tempfile.TemporaryDirectory() as tmp, patch('app.APP_ROOT',Path(tmp)), patch('app.Maintenance') as maintenance:
            maintenance.return_value.snapshot.return_value={'active':False}
            self.assertEqual(app.stop_for_install(),0)

    def test_active_maintenance_is_never_stopped(self):
        with patch('app.Maintenance') as maintenance, patch('app.urlopen') as request:
            maintenance.return_value.snapshot.return_value={'active':True}
            self.assertEqual(app.stop_for_install(),3)
            request.assert_not_called()


if __name__=='__main__':unittest.main(verbosity=2)
