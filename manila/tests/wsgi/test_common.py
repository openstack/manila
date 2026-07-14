# Copyright 2017 Mirantis Inc.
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

import os
import shutil
import tempfile
from unittest import mock

import routes
import webob

from manila import test
from manila.wsgi import common


class FakeApp(common.Application):
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


class FakeController:
    @webob.dec.wsgify(RequestClass=common.Request)
    def __call__(self, req):
        match = req.environ['wsgiorg.routing_args'][1]
        return webob.Response(match['fake_id'])


class WSGICommonTestCase(test.TestCase):

    def setUp(self):
        super().setUp()
        self.temp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.temp_dir, True)

    def test_application_factory(self):
        fake_global_config = mock.Mock()
        kwargs = {"k1": "v1", "k2": "v2"}

        result = FakeApp.factory(fake_global_config, **kwargs)

        fake_global_config.assert_not_called()
        self.assertIsInstance(result, FakeApp)
        for k, v in kwargs.items():
            self.assertTrue(hasattr(result, k))
            self.assertEqual(getattr(result, k), v)

    def test_application___call__(self):
        self.assertRaises(
            NotImplementedError,
            common.Application(), 'fake_environ', 'fake_start_response')

    def test_loader_relative_config_path(self):
        conf = mock.Mock()
        conf.api_paste_config = 'api-paste.ini'
        conf.find_file.return_value = '/etc/manila/api-paste.ini'

        loader = common.Loader(conf)

        conf.find_file.assert_called_once_with('api-paste.ini')
        self.assertEqual('/etc/manila/api-paste.ini', loader.config_path)

    def test_api_paste_config_registered(self):
        self.assertIn('api_paste_config', common.CONF)
        self.assertEqual('api-paste.ini', common.wsgi_opts[0].default)

    def test_loader_relative_config_path_not_found(self):
        conf = mock.Mock()
        conf.api_paste_config = 'api-paste.ini'
        conf.find_file.return_value = None

        self.assertRaises(common.ConfigNotFound, common.Loader, conf)

    def test_loader_absolute_config_path(self):
        conf = mock.Mock()
        conf.api_paste_config = os.path.join(self.temp_dir, 'api-paste.ini')
        with open(conf.api_paste_config, 'w') as f:
            f.write('[app:osapi_share]')

        loader = common.Loader(conf)

        conf.find_file.assert_not_called()
        self.assertEqual(conf.api_paste_config, loader.config_path)

    def test_loader_absolute_config_path_not_found(self):
        conf = mock.Mock()
        conf.api_paste_config = os.path.join(self.temp_dir, 'missing.ini')

        self.assertRaises(common.ConfigNotFound, common.Loader, conf)

    @mock.patch('manila.wsgi.common.deploy')
    def test_loader_load_app(self, mock_deploy):
        mock_deploy.loadapp.return_value = mock.sentinel.app
        conf = mock.Mock()
        conf.api_paste_config = 'api-paste.ini'
        conf.find_file.return_value = '/etc/manila/api-paste.ini'
        loader = common.Loader(conf)

        app = loader.load_app('osapi_share')

        self.assertEqual(mock.sentinel.app, app)
        mock_deploy.loadapp.assert_called_once_with(
            'config:/etc/manila/api-paste.ini', name='osapi_share')

    @mock.patch('manila.wsgi.common.deploy')
    def test_loader_load_app_not_found(self, mock_deploy):
        mock_deploy.loadapp.side_effect = LookupError
        conf = mock.Mock()
        conf.api_paste_config = 'api-paste.ini'
        conf.find_file.return_value = '/etc/manila/api-paste.ini'
        loader = common.Loader(conf)

        self.assertRaises(
            common.PasteAppNotFound, loader.load_app, 'osapi_share')

    def _get_router(self):
        mapper = routes.Mapper()
        mapper.connect('/fake/{fake_id}', controller=FakeController())
        return common.Router(mapper)

    def test_router(self):
        router = self._get_router()

        req = common.Request.blank('/fake/fake-id')
        resp = req.get_response(router)

        self.assertEqual(200, resp.status_int)
        self.assertEqual('fake-id', resp.text)

    def test_router_not_found(self):
        router = self._get_router()

        req = common.Request.blank('/nonexistent')
        resp = req.get_response(router)

        self.assertEqual(404, resp.status_int)
