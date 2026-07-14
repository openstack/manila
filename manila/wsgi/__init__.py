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

# NOTE: Select the oslo.service threading backend before anything imports
# oslo.messaging (which imports oslo_service.service and would otherwise lock
# in oslo.service's default backend). WSGI servers import the API through
# this package (manila.wsgi.api), so it never goes through manila.cmd.
import manila.utils

manila.utils.init_service_backend()
