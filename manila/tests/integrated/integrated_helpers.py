# Copyright 2011 Justin Santa Barbara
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

"""
Provides common functionality for integrated unit tests
"""

from oslo_config import cfg

from manila import test  # For the flags
from manila.tests.integrated.api import client
from manila.wsgi import common as wsgi_common

CONF = cfg.CONF


class _IntegratedTestBase(test.TestCase):
    """Exercise the paste-deployed API pipeline from etc/manila/api-paste.ini.

    The application is called directly; the HTTP server in front of it
    (uWSGI, gunicorn, mod_wsgi, ...) is a deployment concern and is not
    under test here.
    """

    def setUp(self):
        super(_IntegratedTestBase, self).setUp()

        self.flags(**self._get_flags())

        self.app = wsgi_common.Loader(CONF).load_app('osapi_share')
        self.api = client.TestOpenStackClient('fake', 'fake', self.app)

    def _get_flags(self):
        """An opportunity to setup flags, before the app is loaded."""
        return {}
