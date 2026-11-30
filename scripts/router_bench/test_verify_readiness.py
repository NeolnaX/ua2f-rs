#!/usr/bin/env python3
"""No router access: exercise the readiness probe with deterministic replies."""
import unittest

from verify_router import wait_core_ready


class ReadinessTests(unittest.TestCase):
    def test_waits_past_old_pid_absent_pid_and_partial_new_queues(self):
        pids = iter(['42', '', '43', '43'])
        queues = iter(['10010 43', '10010 43\n10011 43'])
        def remote(cmd):
            if cmd.startswith('pidof'):
                return next(pids)
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/ua2f-core', '-q', '10010', '-n', '2', '--ebpf', '/test/ua2f-ebpf'])
            return next(queues)
        self.assertEqual(wait_core_ready(remote, ['42'], 1, 2, 10010, attempts=4, delay=0), '43')

    def test_unrelated_queue_numbers_do_not_satisfy_readiness(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/ua2f-core', '-q', '10010', '-n', '2'])
            return '10020 43\n10021 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, ['42'], 0, 2, 10010, attempts=1, delay=0)

    def test_ebpf_iface_option_is_not_the_ebpf_enable_option(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/cmdline' in cmd:
                return '/usr/bin/ua2f-core\0--ebpf-iface\0br-lan'
            return '10010 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, [], 1, 1, 10010, attempts=1, delay=0)
        self.assertEqual(wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0), '43')

    def test_custom_ua_quotes_are_not_shell_syntax(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/cmdline' in cmd:
                return '\0'.join(['/usr/bin/ua2f-core', '-f', "Agent's --ebpf", '-q', '10010'])
            return '10010 43'
        self.assertEqual(wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0), '43')

    def test_exiting_process_without_cmdline_is_not_ready(self):
        def remote(cmd):
            if cmd.startswith('pidof'):
                return '43'
            if '/cmdline' in cmd:
                return ''
            return '10010 43'
        with self.assertRaises(AssertionError):
            wait_core_ready(remote, [], 0, 1, 10010, attempts=1, delay=0)


if __name__ == '__main__':
    unittest.main()
