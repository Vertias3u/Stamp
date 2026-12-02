# SPDX-License-Identifier: Apache-2.0
"""Optional PassControl-specific adapter; not part of the Stamp protocol."""
from live_check import Failure


def stopped(runner, check):
    headers = {'content-type': 'application/json', 'authorization': 'Bearer ' + runner.env['PC_CONTROL_KEY']}
    path = '/api/control/v1/kill-switch'

    def call(method, body=None):
        status, _, answer = runner.call(method, path, body, headers)
        if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get('data'), dict):
            raise Failure('stop.data: required object absent')
        return answer['data']

    initial = call('GET')
    if initial.get('armed') is not False or initial.get('platform_kill') is not False:
        raise Failure('stop.initial: expected off boolean')
    # Enter the finally BEFORE attempting the write: a timed out PUT may apply.
    try:
        if call('PUT', {'armed': True}).get('armed') is not True:
            raise Failure('stop.armed: expected on boolean')
        check()
    finally:
        try:
            if call('PUT', {'armed': False}).get('armed') is not False:
                raise Failure('stop.restore: expected off boolean')
        finally:
            if call('GET').get('armed') is not False:
                raise Failure('stop.restore: off not confirmed boolean')
