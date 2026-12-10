Threading model
===============

Manila uses Python's native threading for concurrency. All services
(``manila-share``, ``manila-scheduler``, ``manila-data``) run under
oslo.service's threading backend.

The ``manila-api`` service should be deployed behind an external WSGI
server such as uWSGI, gunicorn, or Apache mod_wsgi. The built-in
eventlet-based WSGI server has been removed. See :doc:`apache-httpd` for
deployment examples.

Use ``time.sleep()`` and ``threading`` primitives from the standard
library. The ``@utils.synchronized(...)`` decorator is available for
protecting critical sections against races.
