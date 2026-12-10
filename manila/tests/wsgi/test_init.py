# Copyright 2026 Red Hat, LLC.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License"); you may
#    not use this file except in compliance with the License. You may obtain
#    a copy of the License at
#
#         http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
#    WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
#    License for the specific language governing permissions and limitations
#    under the License.

import subprocess
import sys

from manila import test


class WSGIBackendInitTestCase(test.TestCase):

    def test_wsgi_import_selects_threading_backend(self):
        # Run in a fresh interpreter: manila.tests already selects the
        # backend for this process.
        code = (
            "import manila.wsgi.wsgi\n"
            "from oslo_service import backend\n"
            "print(backend.get_backend_type().value)\n"
        )
        result = subprocess.run(
            [sys.executable, '-W', 'ignore', '-c', code],
            capture_output=True, text=True, check=True)

        self.assertEqual('threading', result.stdout.strip().splitlines()[-1])
