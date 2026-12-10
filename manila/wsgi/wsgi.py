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

"""Manila OS API WSGI application."""


import os
import sys

from oslo_config import cfg
from oslo_log import log as logging
from oslo_reports import guru_meditation_report as gmr
from oslo_reports import opts as gmr_opts

from manila.common import config
from manila import rpc
from manila import service
from manila import version
from manila.wsgi import common as wsgi_common

CONF = cfg.CONF
LOG = logging.getLogger(__name__)


def initialize_application():
    logging.register_options(CONF)
    gmr_opts.set_defaults(CONF)
    # WSGI servers such as Gunicorn can set this flag to prevent their
    # command-line options from being parsed as Oslo configuration options.
    ignore_argv = os.environ.get('MANILA_WSGI_IGNORE_ARGV') == 'true'
    argv = [] if ignore_argv else sys.argv[1:]
    CONF(argv, project="manila", version=version.version_string())
    config.verify_share_protocols()
    config.set_lib_defaults()
    logging.setup(CONF, "manila")
    CONF.log_opt_values(LOG, logging.DEBUG)

    gmr.TextGuruMeditation.setup_autorun(version, conf=CONF)
    rpc.init(CONF)
    service.setup_profiler("manila-api", CONF.host)

    return wsgi_common.Loader(CONF).load_app(name='osapi_share')
