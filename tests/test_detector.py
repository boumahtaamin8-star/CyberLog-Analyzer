import unittest
from core.log_parser import parse_line
from core.detector import detect_repeated_failed_logins

class DetectorTests(unittest.TestCase):
    def test_failed_login_detection(self):
        lines = [
            "Nov 28 10:00:01 server sshd: Failed password for root from 192.0.2.10 port 22",
            "Nov 28 10:00:02 server sshd: Failed password for root from 192.0.2.10 port 22",
            "Nov 28 10:00:03 server sshd: Failed password for root from 192.0.2.10 port 22",
        ]
        events = [parse_line(line) for line in lines]
        self.assertEqual(events[0]["event_type"], "Failed Login")
        self.assertEqual(len(detect_repeated_failed_logins(events, threshold=3)), 1)

if __name__ == "__main__":
    unittest.main()
