#!/usr/bin/env python3

# Copyright 2010 United States Government as represented by the
# Administrator of the National Aeronautics and Space Administration.
# All Rights Reserved.
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.

"""Former starter script for the manila OS API.

The built-in WSGI server has been removed. The ``manila-api`` console
script is kept only so that existing deployments fail with a clear,
actionable message instead of a traceback.
"""

import sys

from oslo_config import cfg
from oslo_log import log

from manila.common import config  # Need to register global_opts  # noqa
from manila import version

CONF = cfg.CONF
LOG = log.getLogger(__name__)

REMOVED_MSG = (
    "The built-in manila-api WSGI server has been removed. Deploy the "
    "manila API with an external WSGI server (for example uWSGI, gunicorn "
    "or Apache mod_wsgi) using the 'manila.wsgi.api:application' entry "
    "point."
)


def main():
    log.register_options(CONF)
    CONF(sys.argv[1:], project='manila',
         version=version.version_string())
    log.setup(CONF, "manila")
    LOG.error(REMOVED_MSG)
    sys.exit(1)


if __name__ == '__main__':
    main()
